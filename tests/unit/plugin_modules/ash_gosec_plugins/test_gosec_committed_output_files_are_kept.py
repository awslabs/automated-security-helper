"""gosec keeps a finding in a file committed under ASH's output directory.

The default output directory, ``.ash/ash_output``, is a fixed path inside the scanned
tree, and a repository can commit files to it. gosec carried its own copy of the drop
of results under the output directory, and the copy removed every result there, so a
finding in a Go file committed under ``.ash/ash_output/hidden/`` never reached the
report. The drop every other scanner shares keeps such a result
(``ScannerPluginBase._drop_results_under_output_dir``), and gosec now takes that one.

gosec exits 1 both when it finds issues and when it hit a processing error, so a run
that exits 1 with no result is no clean scan. The check for that read the report as
gosec wrote it, before the drop, so a run whose only results were files ASH wrote came
out of the drop empty with exit 1 and read as clean. The check now reads what is left
after the drop.

The two refusals say different things. A report with no result at all is gosec failing
to load its packages, and the message gives the remedies for that: the module cache
and a vendor directory. A report whose results were all in files ASH wrote is not
that, and those remedies cannot clear it, so its message names the directories those
results were in. When one is this run's own output directory, it says that
``--output-dir`` with a directory outside the tree is the way out. When only an
earlier run's directory held them, it says to remove that output or move it out of the
tree, and does not mention ``--output-dir``: this run's output directory is no part of
it.

The check for a ``go.work``, or a ``go.mod`` with a local ``replace``, which makes
every link to a directory leaving the tree a refusal, left out this run's whole output
directory. It leaves out ASH's own directories in it (``_ash_output_dirs_inside``), as
the other scanners do, so a ``go.work`` the repository committed there is looked at
like the same file anywhere else, and one ASH wrote is still left out.

These tests run the scan with the subprocess replaced by one that writes a report, so
no gosec binary and no Go toolchain is needed.

Three tests fail with the former drop and the former check:

- ``test_a_finding_in_a_file_committed_under_the_output_dir_is_kept``
- ``test_exit_one_with_only_files_ash_wrote_is_not_a_clean_scan``; with the check
  fixed it still fails while the message is the one for packages that did not load
- ``test_exit_one_with_only_a_committed_file_is_a_finding_and_not_an_error``

Two more fail with the former link check, one for the ``go.work`` and one for the
``go.mod``:
``test_a_committed_go_work_or_local_replace_under_the_output_dir_refuses_a_link``.

The others pass with either. They pin what must not weaken: a result in a file ASH
wrote under the output directory is still dropped, a run that exits 0 stays clean, a
report with no result keeps its message, and outside a git checkout, where nothing
counts as committed, everything under the output directory is still ASH's. A
``go.work`` ASH wrote under the output directory is still left out.

The refusal for results in files ASH wrote names the directories whose results the
drop removed, and not every output directory it can find in the tree. Two tests fail
with the message that named them all and always advised ``--output-dir``:
``test_the_advice_names_the_directory_whose_results_were_dropped`` and
``test_no_output_dir_advice_when_this_runs_output_dir_is_outside_the_tree``.
``test_this_runs_output_dir_inside_the_tree_still_gets_the_advice`` is the control that
passes with either.

gosec also prints a map of the files and packages it could not load or check. With the
output directory inside the tree, ASH's own files fail to load by construction (an
archive's Go members are extracted there with no go.mod), and the scan was refused for
them with remedies that cannot clear it. An entry for a file ASH wrote under its output
directories is now left out the way the drop leaves out a result there, and one for a
file the repository committed there still counts. Five tests fail with the former
count of every entry, which refused a scan for files ASH wrote, and with the remedies
message it gave when the exit 1 came with no result:

- ``test_exit_zero_with_load_errors_only_in_files_ash_wrote_is_clean``
- ``test_exit_one_with_load_errors_only_in_files_ash_wrote_names_the_directory``
- ``test_exit_one_with_load_errors_only_under_an_earlier_runs_output_is_the_earlier_message``
- ``test_a_committed_file_under_the_output_dir_still_counts_as_not_loaded``, which
  counts the committed entry and not the one for the file ASH wrote
- ``test_load_errors_in_the_tree_win_over_the_named_dirs_refusal``: an entry for a file
  of the tree is not hidden behind the advice about the output directory

``test_load_errors_in_the_trees_own_files_keep_the_refusal`` is the control that passes
with either.

Whether a named directory is this run's own is the output-directory classifier's answer
(``GosecScanner._own_output_dirs_inside``). Comparing ``context.output_dir`` as
given got it wrong where that path is not the tree's spelling of the directory: in a
container scan (``/out`` is the host's output directory, which the tree holds under its
own name) and in a workspace scan (the workspace's output directory holds the project's),
the refusal called this run's output an earlier run's and told the user to remove it.
``test_the_container_hosts_output_dir_counts_as_this_runs_own`` and
``test_the_workspace_output_dir_counts_as_this_runs_own`` fail with that comparison.

gosec's map can also key an entry by a package directory, the one gosec was loading
when the package failed as a whole. Under an output directory such a key is left out
with the files ASH wrote there, unless the repository committed a file directly in
that directory: it is then the repository's package, and its entry counts.
``test_a_package_directory_holding_a_committed_file_still_counts_as_not_loaded``
fails with the former answer, which left every such key out, and
``test_a_package_directory_holding_no_committed_file_directly_is_left_out`` is the
control that passes with either: a file committed deeper does not count its parents.

Whether a named directory is this run's own also holds where the names are spelled
apart, and where the directory that held the results is the outer one. Three tests
fail with the former read:

- ``test_this_runs_output_dir_through_a_link_above_the_tree_is_its_own`` and
  ``test_exit_one_under_this_runs_output_dir_through_a_link_gets_the_output_dir_advice``:
  the tree is given through a link and this run's output directory through the real
  path, which a comparison of names as written placed outside the tree
- ``test_exit_one_in_a_dir_holding_this_runs_output_dir_gets_the_output_dir_advice``:
  the results were in a directory that holds this run's output directory, which was
  taken for an earlier run's

Every test in this module reads what git tracks, so all of them run with
``--run-integration`` only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_gosec_plugins import (
    gosec_scanner as gs,
)
from automated_security_helper.plugin_modules.ash_gosec_plugins.gosec_scanner import (
    GosecScanner,
    GosecScannerConfig,
    GosecScannerConfigOptions,
)
from automated_security_helper.schemas.sarif_schema_model import SarifReport
from tests.unit.workspace.test_execution import _git

#: Every test here reads what git tracks.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("no_checkout_above_tmp_path"),
]

DEFAULT_OUTPUT = ".ash/ash_output"

#: A Go file outside ASH's output directory.
SOURCE = "main.go"
#: Committed to git under ASH's default output directory, in a directory ASH never
#: creates there.
COMMITTED = ".ash/ash_output/hidden/app.go"
#: A copy ASH wrote under a directory it creates there. Git does not track it.
ASH_WROTE = ".ash/ash_output/reports/copied.go"
#: Where a scan writes gosec's "Golang errors" map: beside gosec.sarif.
GOLANG_ERRORS_FILE = "gosec.golang-errors.json"

GO_FILE = "package main\n\nfunc main() {}\n"

RULE: Dict[str, Any] = {
    "id": "G104",
    "name": "G104",
    "shortDescription": {"text": "Errors unhandled"},
    "properties": {"tags": ["security", "LOW"], "precision": "high"},
}


@pytest.fixture(autouse=True)
def on_path(monkeypatch):
    monkeypatch.setattr(gs, "find_executable", lambda cmd: f"/fake/bin/{cmd}")


def _result(uri: str) -> Dict[str, Any]:
    return {
        "ruleId": "G104",
        "ruleIndex": 0,
        "level": "warning",
        "message": {"text": "Errors unhandled"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": 3,
                        "endLine": 3,
                        "startColumn": 1,
                        "endColumn": 10,
                        "snippet": {"text": "code"},
                    },
                }
            }
        ],
    }


def _sarif(*uris: str) -> str:
    """A gosec report with one result in each named file."""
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
                            "rules": [RULE],
                        }
                    },
                    "results": [_result(uri) for uri in uris],
                }
            ],
        }
    )


def _tree(root: Path, *, checkout: bool = True) -> Path:
    """``repo/``: a Go module, a file committed under the output directory, a copy.

    With *checkout* the tree is a git checkout in which ``go.mod``, ``main.go`` and
    the committed file are staged. The copy ASH wrote is not.
    """
    source = root / "repo"
    source.mkdir(parents=True, exist_ok=True)
    (source / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n")
    for relative in (SOURCE, COMMITTED, ASH_WROTE):
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(GO_FILE, encoding="utf-8")
    if checkout:
        assert _git(source, "init", "-q").returncode == 0
        added = _git(source, "add", "--", "go.mod", SOURCE, COMMITTED)
        assert added.returncode == 0, added.stderr
    return source


def _scanner(source: Path, output: Path | None = None) -> GosecScanner:
    """A scanner whose output directory is the default one, inside the tree, unless
    ``output`` names another."""
    output = source / DEFAULT_OUTPUT if output is None else output
    return GosecScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=get_default_config(),
        ),
        config=GosecScannerConfig(enabled=True, options=GosecScannerConfigOptions()),
    )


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


def _scan(
    scanner: GosecScanner,
    monkeypatch,
    sarif_text: str,
    exit_code: int,
    stdout: str = '{"Golang errors": {}}',
) -> SarifReport:
    """The scan with the subprocess replaced by one that writes ``sarif_text``.

    ``stdout`` is gosec's JSON report on stdout: by default one for a run that loaded
    every package."""

    def run(command, results_dir=None, env=None, timeout=None, cwd=None, **_):
        written = next(a for a in command if a.startswith("-out="))
        path = Path(written.split("=", 1)[1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(sarif_text, encoding="utf-8")
        scanner.exit_code = exit_code
        return {"returncode": exit_code, "stdout": stdout, "stderr": ""}

    monkeypatch.setattr(scanner, "_run_subprocess", run)
    return scanner.scan(target=Path(scanner.context.source_dir), target_type="source")


def _uris(report: SarifReport) -> List[str]:
    """The file each result is located in, in the report's order."""
    return [
        result.locations[0].physicalLocation.root.artifactLocation.uri
        for result in report.get_all_results()
    ]


def test_a_finding_in_a_file_committed_under_the_output_dir_is_kept(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path)
    sarif = _sarif(SOURCE, COMMITTED, ASH_WROTE)

    report = _scan(_scanner(source), monkeypatch, sarif, exit_code=1)

    assert _uris(report) == [SOURCE, COMMITTED]


def test_a_finding_in_a_file_ash_wrote_under_the_output_dir_is_dropped(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path)

    report = _scan(
        _scanner(source), monkeypatch, _sarif(SOURCE, ASH_WROTE), exit_code=1
    )

    assert _uris(report) == [SOURCE]


def test_exit_one_with_only_files_ash_wrote_is_not_a_clean_scan(tmp_path, monkeypatch):
    """gosec exits 1 for a processing error too. With nothing left after the drop,
    the run has shown no finding in the tree, so it is refused as it is when the
    report holds no result at all.

    The report held a result, so the remedies for packages that did not load (the
    module cache, a vendor directory) cannot clear this refusal. The message names
    ASH's output directory inside the tree, where gosec's only findings were, and the
    ``--output-dir`` that gets it out of the tree. The scan wraps the message with the
    path of gosec's log, which is under the output directory too, so the directory is
    looked for in the quotes the message puts around it.
    """
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source), monkeypatch, _sarif(ASH_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert f"'{DEFAULT_OUTPUT}'" in text, text
    assert "--output-dir" in text, text
    assert "go mod download" not in text, text
    assert "go mod vendor" not in text, text


def test_exit_one_with_a_report_holding_no_result_keeps_the_remedies_message(
    tmp_path, monkeypatch
):
    """The other refusal, as it was: gosec wrote a report with no result at all, so
    the packages may not have loaded, and the message gives the module cache and the
    vendor directory as the remedies. Nothing in it is about the output directory."""
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source), monkeypatch, _sarif(), exit_code=1)

    text = str(raised.value)
    assert "gosec exited 1 but reported no findings in the scanned tree" in text, text
    for remedy in ("go mod download", "go mod vendor", "GOPROXY=off", "GOTOOLCHAIN"):
        assert remedy in text, text
    assert "not treated as clean" in text, text
    assert "--output-dir" not in text, text


def test_exit_one_with_only_a_committed_file_is_a_finding_and_not_an_error(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path)

    report = _scan(_scanner(source), monkeypatch, _sarif(COMMITTED), exit_code=1)

    assert _uris(report) == [COMMITTED]


def test_exit_zero_with_only_files_ash_wrote_is_clean(tmp_path, monkeypatch):
    source = _tree(tmp_path)

    report = _scan(_scanner(source), monkeypatch, _sarif(ASH_WROTE), exit_code=0)

    assert _uris(report) == []


def test_outside_a_git_checkout_everything_under_the_output_dir_is_dropped(
    tmp_path, monkeypatch
):
    source = _tree(tmp_path, checkout=False)
    sarif = _sarif(SOURCE, COMMITTED, ASH_WROTE)

    report = _scan(_scanner(source), monkeypatch, sarif, exit_code=1)

    assert _uris(report) == [SOURCE]


#: A go.work and a go.mod with a local ``replace``, written as the refusal tests of
#: test_gosec_scanner_behavior.py write them. A ``use`` line and the right side of a
#: ``replace`` that is a file path both name module directories by file path.
GO_WORK = "go 1.22\n\nuse .\n"
GO_MOD_WITH_A_LOCAL_REPLACE = (
    "module example.com/demo\n\ngo 1.22\n\nrequire m v0.0.0\n\nreplace m => ./y@v1\n"
)

#: The link the tests below put in the tree, to a directory beside it. No Go import
#: path can spell its name (it holds a space), so a link of that name is run on unless
#: a go.work or a local replace names it.
LINK = "docs/my docs"

#: Where the tests below commit a file: a directory ASH never creates under its
#: output directory, the one ``COMMITTED`` is in.
COMMITTED_DIR = ".ash/ash_output/hidden"
#: Where they leave one ASH wrote, git listing nothing there: a directory ASH creates,
#: the one ``ASH_WROTE`` is in.
ASH_DIR = ".ash/ash_output/reports"


def _commit(source: Path, relative: str, text: str) -> None:
    """Write ``relative`` below ``source`` and stage it, as a repository commits a file."""
    path = source / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    added = _git(source, "add", "--", relative)
    assert added.returncode == 0, added.stderr


def _link_outside(tmp_path: Path, source: Path) -> None:
    """Put ``LINK`` in the tree, a link to a directory beside it."""
    outside = tmp_path / "outside" / "dir"
    outside.mkdir(parents=True)
    link = source / LINK
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside, target_is_directory=True)


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
@pytest.mark.parametrize(
    "name, text",
    [("go.work", GO_WORK), ("go.mod", GO_MOD_WITH_A_LOCAL_REPLACE)],
    ids=["go.work", "go.mod-with-a-local-replace"],
)
def test_a_committed_go_work_or_local_replace_under_the_output_dir_refuses_a_link(
    tmp_path, monkeypatch, name, text
):
    """A ``use`` line in a go.work and the right side of a ``replace`` in a go.mod name
    module directories by file path, so the go command reads a link to a directory
    under any name, and the scan refuses one that leaves the tree. A file of either
    kind that the repository committed under ASH's output directory is the tree's own:
    the check looks at it as it does at the same file anywhere else (the refusal tests
    of test_gosec_scanner_behavior.py), so the link is refused and gosec is never
    started. The check left out this run's whole output directory, found neither file,
    and the scan went on.
    """
    source = _tree(tmp_path)
    _commit(source, f"{COMMITTED_DIR}/{name}", text)
    _link_outside(tmp_path, source)

    with pytest.raises(ScannerError) as refused:
        _scan(_scanner(source), monkeypatch, _sarif(SOURCE), exit_code=1)

    message = str(refused.value)
    assert f"'{LINK}': link leaves the scanned tree" in message, message
    assert "names module directories by file path" in message, message
    assert "gosec was not started" in message, message


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_a_go_work_ash_wrote_under_the_output_dir_is_still_left_out(
    tmp_path, monkeypatch
):
    """Control: the go.work of the test above, in a directory ASH creates under its
    output directory and that git lists nothing in, is a file ASH wrote and not the
    tree's own. The check leaves it out, so the link is run on and gosec's finding is
    reported."""
    source = _tree(tmp_path)
    (source / ASH_DIR / "go.work").write_text(GO_WORK, encoding="utf-8")
    _link_outside(tmp_path, source)

    report = _scan(_scanner(source), monkeypatch, _sarif(SOURCE), exit_code=1)

    assert _uris(report) == [SOURCE]


# ---------------------------------------------------------------------------
# The refusal names where the dropped results were
# ---------------------------------------------------------------------------

#: This run's output directory in the tests below, where a test puts it inside the
#: tree, beside the default one an earlier run left, and a copy ASH wrote under it.
#: Git lists nothing there.
OWN_DIR = "out"
OWN_WROTE = "out/reports/copied.go"


def test_the_advice_names_the_directory_whose_results_were_dropped(
    tmp_path, monkeypatch
):
    """The refusal names where the dropped results were, not every output directory it
    can find in the tree. This run's output directory, ``out``, is inside the tree and
    held none of them: gosec's only result was in the ``reports`` directory under the
    ``.ash/ash_output`` an earlier run left. The message names that directory, and not
    ``out`` or the other directories ASH writes under ``.ash/ash_output``.

    Fails at the base, which named every output directory it found, ``out`` first.
    """
    source = _tree(tmp_path)
    output = source / OWN_DIR
    output.mkdir()

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source, output), monkeypatch, _sarif(ASH_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    # The directory the copy is in, or the ``.ash/ash_output`` that holds it.
    assert any(f"'{name}'" in text for name in (ASH_DIR, DEFAULT_OUTPUT)), text
    assert f"'{OWN_DIR}'" not in text, text
    for other in ("analysis", "scanners", "converted"):
        assert f"'{DEFAULT_OUTPUT}/{other}'" not in text, text


def test_no_output_dir_advice_when_this_runs_output_dir_is_outside_the_tree(
    tmp_path, monkeypatch
):
    """``--output-dir`` would change nothing here: this run's output directory is
    already outside the tree, and the only result gosec reported was in a file an
    earlier run left under ``.ash/ash_output``. The message names that directory, says
    to remove that output or move it out of the tree, and does not give the
    ``--output-dir`` advice.

    Fails at the base, which gave the ``--output-dir`` advice for every result it
    dropped.
    """
    source = _tree(tmp_path)
    output = tmp_path / "ash-out"
    output.mkdir()

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source, output), monkeypatch, _sarif(ASH_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert any(f"'{name}'" in text for name in (ASH_DIR, DEFAULT_OUTPUT)), text
    assert "--output-dir" not in text, text
    assert "Remove the output an earlier run left" in text, text


def test_this_runs_output_dir_inside_the_tree_still_gets_the_advice(
    tmp_path, monkeypatch
):
    """Control: this run's output directory, ``out``, is inside the tree and held
    gosec's only result, so ``--output-dir`` with a directory outside the tree is the
    way out, and the message names ``out``. It passes with the message that named every
    directory and always gave the advice.
    """
    source = _tree(tmp_path)
    output = source / OWN_DIR
    output.mkdir()

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source, output), monkeypatch, _sarif(OWN_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert f"'{OWN_DIR}'" in text, text
    assert "--output-dir" in text, text


# ---------------------------------------------------------------------------
# gosec's map of what it could not load
# ---------------------------------------------------------------------------


def test_exit_zero_with_load_errors_only_in_files_ash_wrote_is_clean(
    tmp_path, monkeypatch
):
    """The map lists a copy ASH wrote under its output directory, which fails to load
    because ASH wrote no go.mod beside it. The entry is left out the way the drop leaves
    out a result in that file, so the scan completes.

    Fails at the base, which refused the scan for every entry of the map.
    """
    source = _tree(tmp_path)

    report = _scan(
        _scanner(source),
        monkeypatch,
        _sarif(),
        exit_code=0,
        stdout=_load_errors(ASH_WROTE),
    )

    assert _uris(report) == []


def test_exit_one_with_load_errors_only_in_files_ash_wrote_names_the_directory(
    tmp_path, monkeypatch
):
    """gosec exited 1 with no result in the tree and an entry only for a file ASH
    wrote, so its exit 1 cannot be read. The remedies for packages that did not load
    (the module cache, a vendor directory) clear nothing here, so the refusal is the one
    for the output directory: it names it and the ``--output-dir`` that gets it out of
    the tree.

    Fails at the base, which gave the remedies message.
    """
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(
            _scanner(source),
            monkeypatch,
            _sarif(),
            exit_code=1,
            stdout=_load_errors(ASH_WROTE),
        )

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert f"'{DEFAULT_OUTPUT}'" in text, text
    assert "--output-dir" in text, text
    assert "go mod download" not in text, text
    assert "go mod vendor" not in text, text


def test_exit_one_with_load_errors_only_under_an_earlier_runs_output_is_the_earlier_message(
    tmp_path, monkeypatch
):
    """This run's output directory is ``out``, and the only entry is for a file under
    the ``.ash/ash_output`` an earlier run left, which git can speak for in this
    checkout. ``--output-dir`` would change nothing, so the refusal says to remove that
    output and gives neither that advice nor the remedies for packages that did not
    load.

    Fails at the base, which gave the remedies message.
    """
    source = _tree(tmp_path)
    output = source / OWN_DIR
    output.mkdir()

    with pytest.raises(ScannerError) as raised:
        _scan(
            _scanner(source, output),
            monkeypatch,
            _sarif(),
            exit_code=1,
            stdout=_load_errors(ASH_WROTE),
        )

    text = str(raised.value)
    assert "Remove the output an earlier run left" in text, text
    assert "--output-dir" not in text, text
    assert "go mod download" not in text, text


def test_a_committed_file_under_the_output_dir_still_counts_as_not_loaded(
    tmp_path, monkeypatch
):
    """An entry for a file the repository committed under the output directory is about
    the tree, as a result in it is, so it counts: the count is 1, the committed file's
    entry, and not 2. The map file keeps both entries.

    Fails at the base, which counted every entry and called each a file.
    """
    source = _tree(tmp_path)
    scanner = _scanner(source)

    with pytest.raises(ScannerError) as raised:
        _scan(
            scanner,
            monkeypatch,
            _sarif(),
            exit_code=0,
            stdout=_load_errors(COMMITTED, ASH_WROTE),
        )

    text = str(raised.value)
    assert "errors for 1 entry" in text, text
    written = Path(scanner.results_dir).absolute() / "source" / GOLANG_ERRORS_FILE
    assert written.as_posix() in text, text
    assert sorted(json.loads(written.read_text(encoding="utf-8"))) == sorted(
        [COMMITTED, ASH_WROTE]
    )


def test_load_errors_in_the_tree_win_over_the_named_dirs_refusal(tmp_path, monkeypatch):
    """gosec exited 1 with no result left, and the map lists a file of the tree beside a
    copy ASH wrote. A load error in the tree is real, and the advice about the output
    directory must not hide it: the refusal counts the entry in the tree, names the map
    file and gives the remedies, and does not advise ``--output-dir``.

    Fails at the base, which gave the remedies message with no count and no map file.
    """
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(
            _scanner(source),
            monkeypatch,
            _sarif(),
            exit_code=1,
            stdout=_load_errors(SOURCE, ASH_WROTE),
        )

    text = str(raised.value)
    assert "errors for 1 entry" in text, text
    assert GOLANG_ERRORS_FILE in text, text
    assert "not treated as complete" in text, text
    assert "go mod download" in text, text
    assert "--output-dir" not in text, text


def test_load_errors_in_the_trees_own_files_keep_the_refusal(tmp_path, monkeypatch):
    """Control: an entry for a file outside the output directory is a package that did
    not load, and the scan is refused with the remedies for it. It passes with the
    former count too, which this test does not pin the wording of."""
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(
            _scanner(source),
            monkeypatch,
            _sarif(),
            exit_code=0,
            stdout=_load_errors(SOURCE),
        )

    text = str(raised.value)
    assert "not treated as complete" in text, text
    assert "go mod download" in text, text


def test_a_package_directory_holding_a_committed_file_still_counts_as_not_loaded(
    tmp_path, monkeypatch
):
    """gosec keys the error of a package that failed to load as a whole by the
    package's directory. ``hidden`` holds the Go file the repository committed under
    the output directory, so its entry is about the tree, as the entry for that file
    is, and counts: the count is 1. The message gives the count, names no key and
    quotes no error.

    Fails at the base, which left the entry out as one for a directory ASH wrote and
    graded the scan as complete.
    """
    source = _tree(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(
            _scanner(source),
            monkeypatch,
            _sarif(),
            exit_code=0,
            stdout=_load_errors(COMMITTED_DIR),
        )

    text = str(raised.value)
    assert "gosec recorded errors for 1 entry" in text, text
    assert COMMITTED_DIR not in text, text
    assert "PLANTED-LOAD-ERROR" not in text, text


def test_a_package_directory_holding_no_committed_file_directly_is_left_out(
    tmp_path, monkeypatch
):
    """Control: only a file committed directly in a directory makes its entry count,
    not one deeper. The entry is for the output directory itself, whose only
    committed file is in ``hidden`` below it, so it is left out like an entry for a
    file ASH wrote and the scan is graded. It passes at the base too, which left out
    every such entry.
    """
    source = _tree(tmp_path)

    report = _scan(
        _scanner(source),
        monkeypatch,
        _sarif(),
        exit_code=0,
        stdout=_load_errors(DEFAULT_OUTPUT),
    )

    assert _uris(report) == []


# ---------------------------------------------------------------------------
# Whose output directory a named one is
# ---------------------------------------------------------------------------


def test_the_container_hosts_output_dir_counts_as_this_runs_own(tmp_path, monkeypatch):
    """In ASH's container the scan reads the host's source at ``/src`` and writes to
    ``/out``, the host's output directory. When that is inside the host's source the
    tree holds it too, as ``out``, and it is this run's own although the context's
    output directory, standing for ``/out`` here, is outside the tree. The refusal
    advises ``--output-dir`` and quotes ``out``.

    Fails at the base, which compared the context's output directory as given, saw it
    outside the tree, and called ``out`` an earlier run's: it gave the advice to remove
    it, which deletes this run's reports.
    """
    source = _tree(tmp_path)
    (source / OWN_DIR).mkdir()
    mount = tmp_path / "out-mount"
    mount.mkdir()
    monkeypatch.setenv("ASH_ACTUAL_SOURCE_DIR", "/host/proj")
    monkeypatch.setenv("ASH_ACTUAL_OUTPUT_DIR", "/host/proj/out")

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source, mount), monkeypatch, _sarif(OWN_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert f"'{OWN_DIR}'" in text, text
    assert "--output-dir" in text, text
    assert "Remove the output an earlier run left" not in text, text


def test_the_workspace_output_dir_counts_as_this_runs_own(tmp_path, monkeypatch):
    """A workspace project at the root of the tree writes to
    ``.ash/ash_output/projects/app``, and the workspace's output directory,
    ``.ash/ash_output``, holds it and the unified results. The checkout tracks a file
    under ``.ash/ash_output``, so the drop lists ASH's own subdirectory of it
    (``.ash/ash_output/reports``) and not the directory whole, and that subdirectory is
    below the workspace's output directory, which is this run's own. The refusal advises
    ``--output-dir``.

    Fails at the base, which compared the project's output directory, found it was not
    among the directories the results were dropped from, and called the workspace's an
    earlier run's.
    """
    source = _tree(tmp_path)
    workspace = source / DEFAULT_OUTPUT
    project = workspace / "projects" / "app"
    project.mkdir(parents=True)
    scanner = GosecScanner(
        context=PluginContext(
            source_dir=source,
            output_dir=project,
            work_dir=project / "converted",
            workspace_output_dir=workspace,
            config=get_default_config(),
        ),
        config=GosecScannerConfig(enabled=True, options=GosecScannerConfigOptions()),
    )

    with pytest.raises(ScannerError) as raised:
        _scan(scanner, monkeypatch, _sarif(ASH_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert "--output-dir" in text, text
    assert "Remove the output an earlier run left" not in text, text


def _tree_through_a_link(tmp_path: Path) -> Tuple[Path, Path]:
    """The tree and this run's output directory, spelled apart.

    The tree is built under ``real/`` and given as ``link/repo``, through ``link``, a
    link to that directory beside it. This run's output directory, ``out``
    (``OWN_DIR``), is given through the real path, ``real/repo/out``, and created. The
    two spellings share no text prefix, and the directory is inside the tree.
    """
    real = _tree(tmp_path / "real")
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "real", target_is_directory=True)
    output = real / OWN_DIR
    output.mkdir()
    return link / real.name, output


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_this_runs_output_dir_through_a_link_above_the_tree_is_its_own(
    tmp_path, monkeypatch
):
    """The tree is given through a link above it and this run's output directory
    through the real path, so the two share no text prefix. They are one tree all the
    same, and ``out`` is inside it and is this run's own.

    Fails at the base, which placed the output directory by its text and found it
    outside the tree.
    """
    # A host that is itself inside ASH's container would add the host's output
    # directory as a candidate of its own.
    monkeypatch.delenv("ASH_ACTUAL_SOURCE_DIR", raising=False)
    monkeypatch.delenv("ASH_ACTUAL_OUTPUT_DIR", raising=False)
    source, output = _tree_through_a_link(tmp_path)

    assert _scanner(source, output)._own_output_dirs_inside(source) == [Path(OWN_DIR)]


@pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)
def test_exit_one_under_this_runs_output_dir_through_a_link_gets_the_output_dir_advice(
    tmp_path, monkeypatch
):
    """The same spellings, with gosec's only result in a file ASH wrote under ``out``.
    ``out`` is this run's own output directory, so the refusal advises ``--output-dir``
    with a directory outside the tree and does not call the output an earlier run's,
    as ``test_this_runs_output_dir_inside_the_tree_still_gets_the_advice`` has it.

    Fails at the base, which could not place this run's output directory inside the
    tree by its text, took ``out`` for an earlier run's and gave the advice to remove
    it, which deletes this run's reports.
    """
    source, output = _tree_through_a_link(tmp_path)

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source, output), monkeypatch, _sarif(OWN_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert f"'{OWN_DIR}'" in text, text
    assert "--output-dir" in text, text
    assert "an earlier ASH run wrote" not in text, text


def test_exit_one_in_a_dir_holding_this_runs_output_dir_gets_the_output_dir_advice(
    tmp_path, monkeypatch
):
    """The tree is a checkout in which git tracks nothing under ``.ash/ash_output``,
    so the earlier run's ``.ash/ash_output`` is named whole, and it is the directory
    gosec's only result was dropped from. This run writes to
    ``.ash/ash_output/mine``, inside it, so that directory holds this run's reports
    and the refusal advises ``--output-dir`` with a directory outside the tree.

    Fails at the base, which took a dropped directory for this run's only when it was
    at or below this run's own, called ``.ash/ash_output`` an earlier run's and gave
    the advice to remove it, which deletes this run's reports.
    """
    source = _tree(tmp_path, checkout=False)
    assert _git(source, "init", "-q").returncode == 0
    added = _git(source, "add", "--", "go.mod", SOURCE)
    assert added.returncode == 0, added.stderr
    output = source / DEFAULT_OUTPUT / "mine"
    output.mkdir()

    with pytest.raises(ScannerError) as raised:
        _scan(_scanner(source, output), monkeypatch, _sarif(ASH_WROTE), exit_code=1)

    text = str(raised.value)
    assert "not treated as clean" in text, text
    assert f"'{DEFAULT_OUTPUT}'" in text, text
    assert "--output-dir" in text, text
    assert "an earlier ASH run wrote" not in text, text
