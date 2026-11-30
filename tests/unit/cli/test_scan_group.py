# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash scan`` is a group of subjects: ``fs`` scans a directory, ``workspace`` the
projects of a workspace file (tests/unit/cli/test_scan_workspace_subject.py).

What is pinned here:

* ``ash scan fs [PATH]`` takes the directory as an argument and prints no
  deprecation line.
* The three older spellings still run the scan and print ONE line to stderr, never
  stdout, with the exit code unchanged: bare ``ash [options]``, ``ash scan
  [options]`` with no subject, and ``--source-dir`` on ``fs``. A workspace scan with
  no subject prints its own line, which the file named above pins.
* A scan with no subject, ``ash scan [options]`` or bare ``ash [options]``, and an
  option that names an image or a clone (``--image``, ``--image-archive``,
  ``--image-layout``, ``--source-git``) prints no line: such a scan is a subject of
  its own, and the line would send it to ``ash scan fs``. ``ash scan --image REF`` is
  the form the image page gives, and it still hands the engine the image and no
  directory.
* A subject may follow options, as ``ash --output-dir out scan fs .`` hands the
  root's option on in front of it.
* Two different directories, one as the argument and one with ``--source-dir``,
  are refused whether each was typed or given by a ``--cli-json-input`` document.
* ``ash scan --help`` lists the subjects without importing the scan engine.

Every case that reaches the engine passes ``--shard-index 3`` without
``--shard-count``, which the engine refuses with ASH's usage-error code right after
the deprecation line would print, so no case scans anything. The one exception is the
documented image scan, which replaces run_ash_scan instead and reads what the engine
hands it.
"""

from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest
import typer
from typer.testing import CliRunner

from automated_security_helper.cli import scan_group
from automated_security_helper.cli.main import app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

pytestmark = pytest.mark.unit

#: The line each spelling prints, up to the part that names the replacement.
BARE_LINE = "`ash` without a subcommand runs a scan"
NO_SUBJECT_LINE = "`ash scan` without a subject is deprecated"
SOURCE_DIR_LINE = "`--source-dir` is deprecated"

#: Fails at once in the engine: a shard index needs a shard count.
FAILS_FAST = ["--shard-index", "3"]


def _invoke(args: list[str], **kwargs):
    return CliRunner().invoke(app, args, prog_name="ash", **kwargs)


def _deprecation_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("Deprecated:")]


def _one_line(text: str) -> str:
    return " ".join(text.split())


def test_scan_help_still_lists_the_scan_options():
    # Tools read `ash scan --help` for the scan's options (the deploy gates probe it
    # for --fail-on-incomplete-scanners), so a no-subject --help is fs's.
    result = _invoke(["scan", "--help"])

    assert result.exit_code == 0, result.output
    assert "Usage: ash scan fs [OPTIONS] [PATH]" in result.output
    assert "--shard-count" in result.output
    assert "--mode" in result.output
    # The form with no subject still takes the workspace options, so a tool that reads
    # this help for what `ash scan` accepts finds them.
    assert "--allow-missing-projects" in result.output
    # The subjects are listed in the epilog: this help is `fs`'s, so the group's own
    # command list is never printed.
    assert "Subjects of `ash scan`: fs" in result.output
    assert "workspace (scan the projects of a .code-workspace file)" in _one_line(
        result.output
    )


def test_a_path_key_in_a_json_document_is_accepted_without_a_subject(engine, tmp_path):
    document = tmp_path / "params.json"
    document.write_text(json.dumps({"path": "from/json"}), encoding="utf-8")

    result = _invoke(["scan", "--cli-json-input", str(document)])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["from/json"]


def test_a_directory_after_a_double_dash_is_not_a_subject_less_scan_of_it(engine):
    result = _invoke(["scan", "--", "somewhere"])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "'somewhere' is not a scan subject" in result.output
    assert engine.calls == []


def test_a_dashed_directory_after_a_double_dash_is_suggested_with_one(engine):
    result = _invoke(["scan", "--", "-build"])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "ash scan fs -- -build" in result.output
    assert "(subjects: fs, workspace)" in result.output
    assert engine.calls == []


def test_fs_help_takes_a_path_argument_and_every_option_of_a_directory_scan():
    result = _invoke(["scan", "fs", "--help"])

    assert result.exit_code == 0, result.output
    assert "Usage: ash scan fs [OPTIONS] [PATH]" in result.output
    assert "--mode" in result.output
    assert "--shard-index" in result.output
    # The options of a workspace scan are the workspace subject's, and its help says
    # where they went. The declared options are checked, not the help text: the
    # --source-git help names --workspace among the options it excludes.
    fs = typer.main.get_command(app).commands["scan"].commands["fs"]
    offered = {opt for param in fs.params for opt in param.opts + param.secondary_opts}
    for option in (
        "--workspace",
        "--workspace-config",
        "--allow-missing-projects",
        "--dry-run",
    ):
        assert option not in offered, option
    assert "ash scan workspace" in _one_line(result.output)


def test_fs_prints_no_deprecation_line():
    result = _invoke(["scan", "fs", *FAILS_FAST])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert _deprecation_lines(result.output) == []


@pytest.mark.parametrize(
    ("args", "line"),
    [
        pytest.param(["scan", *FAILS_FAST], NO_SUBJECT_LINE, id="scan-without-subject"),
        pytest.param([*FAILS_FAST], BARE_LINE, id="bare-ash"),
        pytest.param(
            ["scan", "fs", "--source-dir", ".", *FAILS_FAST],
            SOURCE_DIR_LINE,
            id="source-dir-on-fs",
        ),
    ],
)
def test_a_legacy_spelling_prints_one_line_on_stderr_and_keeps_its_exit_code(
    args, line
):
    result = _invoke(args)

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    lines = _deprecation_lines(result.stderr)
    assert len(lines) == 1, result.stderr
    assert line in lines[0]
    assert "will be removed in ASH v4.0" in lines[0]
    assert "ash scan fs" in lines[0]
    assert _deprecation_lines(result.stdout) == [], (
        "a script's stdout is never handed it"
    )


def test_the_subject_less_line_still_prints_inside_the_container(monkeypatch):
    # `./ash --source-dir X` leaves the one deprecation line to the scan inside the
    # container, so that scan must not silence it there.
    monkeypatch.setenv("ASH_IN_CONTAINER", "1")

    result = _invoke(["scan", *FAILS_FAST])

    lines = _deprecation_lines(result.stderr)
    assert len(lines) == 1 and NO_SUBJECT_LINE in lines[0], result.stderr


def test_scan_without_subject_and_with_source_dir_prints_one_line_not_two():
    result = _invoke(["scan", "--source-dir", ".", *FAILS_FAST])

    assert len(_deprecation_lines(result.stderr)) == 1, result.stderr


#: The image the image page scans first (docs/content/how-to/scan-container-images.md).
IMAGE_REF = "registry.example.com/team/app:1.2.3"
#: The first image scan the image page gives.
DOCUMENTED_IMAGE_SCAN = ["scan", "--image", IMAGE_REF]
#: What the engine prints for ``FAILS_FAST``, after the place the line prints.
SHARD_REFUSAL = "--shard-index requires --shard-count"
#: The binding the engine calls the scan through, the seam cli/scan.py documents for a
#: test's patch.
RUN_ASH_SCAN = "automated_security_helper.cli.scan.run_ash_scan"


@pytest.fixture
def no_ash_variables(monkeypatch):
    """Every ASH_* variable of the host is removed. A scope variable is refused beside
    an image before the shard check, which would stop a row short of the place the line
    prints, and any of them could turn the pass-through row's exit from 0."""
    for name in list(os.environ):
        if name.startswith("ASH_"):
            monkeypatch.delenv(name, raising=False)


def test_the_documented_image_scan_prints_no_subject_less_line(
    no_ash_variables, tmp_path, monkeypatch
):
    """``ash scan --image REF`` is how the image page scans an image. An image is a
    subject of its own, which ``ash scan`` has no name for yet, so the subject-less
    line, whose advice (``ash scan fs <path>``) would turn the scan into a directory
    scan, is not printed for it.

    The image scan runs the real engine up to run_ash_scan, which is replaced, and the
    row reads what it is handed: the reference as the image and no directory, as
    ``ash scan fs --image`` hands it
    (tests/unit/cli/test_image_options_name_one_subject.py). The control is the
    subject-less directory scan, which still prints the line, so the empty answer is
    not the line having stopped printing."""
    monkeypatch.chdir(tmp_path)
    control = _invoke(["scan", *FAILS_FAST])
    with patch(RUN_ASH_SCAN) as run:
        result = _invoke(DOCUMENTED_IMAGE_SCAN)

    assert control.exit_code == ASH_EXIT_USAGE_ERROR, control.output
    (line,) = _deprecation_lines(control.stderr)
    assert NO_SUBJECT_LINE in line, control.stderr
    assert result.exit_code == 0, result.output
    assert run.call_count == 1
    kwargs = run.call_args.kwargs
    assert kwargs["image"] == IMAGE_REF
    assert kwargs["image_archive"] is None
    assert kwargs["image_layout"] is None
    assert kwargs["source_dir"] is None
    assert _deprecation_lines(result.output) == [], result.output


def test_bare_ash_with_an_image_prints_no_line(no_ash_variables, tmp_path):
    """Bare ``ash`` runs the same scan, and an image names its subject there as well,
    so the bare line, whose advice is ``ash scan fs <path>`` too, is not printed. The
    control is the bare directory scan, which still prints it."""
    control = _invoke(["--source-dir", str(tmp_path), *FAILS_FAST])
    result = _invoke([*DOCUMENTED_IMAGE_SCAN[1:], *FAILS_FAST])

    assert control.exit_code == ASH_EXIT_USAGE_ERROR, control.output
    (line,) = _deprecation_lines(control.stderr)
    assert BARE_LINE in line, control.stderr
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert SHARD_REFUSAL in result.output, result.output
    assert _deprecation_lines(result.output) == [], result.output


@pytest.mark.parametrize(
    "named",
    [
        pytest.param(["--image-archive", "app.tar"], id="image-archive"),
        pytest.param(["--image-layout", "./app-layout/"], id="image-layout"),
        pytest.param(
            ["--source-git", "https://example.com/team/repo.git"], id="source-git"
        ),
    ],
)
def test_bare_ash_with_another_image_option_or_a_clone_prints_no_line(
    named, no_ash_variables
):
    """The same for the other options that name an image, and for a clone."""
    result = _invoke([*named, *FAILS_FAST])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert SHARD_REFUSAL in result.output, result.output
    assert _deprecation_lines(result.output) == [], result.output


@pytest.mark.parametrize(
    "named",
    [
        pytest.param(["--image-archive", "app.tar"], id="image-archive"),
        pytest.param(["--image-layout", "./app-layout/"], id="image-layout"),
        pytest.param(
            [
                "--image",
                "registry.example.com/team/app:1.2.3",
                "--image",
                "registry.example.com/team/db:4.5",
            ],
            id="image-repeated",
        ),
        pytest.param(
            [
                "--image",
                "registry.example.com/team/app:1.2.3,registry.example.com/team/db:4.5",
            ],
            id="image-comma-list",
        ),
        pytest.param(
            ["--source-git", "https://example.com/team/repo.git"], id="source-git"
        ),
    ],
)
def test_an_image_or_a_clone_with_no_subject_prints_no_subject_less_line(
    named, no_ash_variables
):
    """The other image forms the image page gives, and a scan of a remote repository,
    which is a subject of its own too (``scan_group.OTHER_SUBJECT_OPTIONS``)."""
    result = _invoke(["scan", *named, *FAILS_FAST])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert SHARD_REFUSAL in result.output, result.output
    assert _deprecation_lines(result.output) == [], result.output


@pytest.mark.parametrize(
    ("args", "line"),
    [
        pytest.param(
            ["scan", "--git-ref", "main", *FAILS_FAST],
            NO_SUBJECT_LINE,
            id="git-ref-alone-names-no-clone",
        ),
        pytest.param(
            ["--git-ref", "main", *FAILS_FAST],
            BARE_LINE,
            id="bare-git-ref-alone-names-no-clone",
        ),
    ],
)
def test_the_lines_an_image_or_a_clone_does_not_silence(args, line, no_ash_variables):
    """Controls. ``--git-ref`` alone names no clone (the engine refuses it without
    ``--source-git``), so that scan is the directory scan with no subject and is told
    so, by ``ash scan`` and by bare ``ash``."""
    result = _invoke(args)

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    (printed,) = _deprecation_lines(result.stderr)
    assert line in printed, result.stderr


def test_a_subject_may_follow_options():
    # `3` is the value of --shard-index; the first word that is not an option or a
    # value is the subject, so this is `scan fs`, not the subject-less form.
    result = _invoke(["scan", "--shard-index", "3", "fs"])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert _deprecation_lines(result.output) == []


def test_root_options_given_before_scan_reach_fs():
    result = _invoke(["--shard-index", "3", "scan", "fs"])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "does not take" not in result.output
    assert "--shard-index requires --shard-count" in result.output
    assert _deprecation_lines(result.output) == []


def test_an_unknown_subject_is_refused_and_names_the_way_to_scan_a_directory():
    result = _invoke(["scan", "somewhere"])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "'somewhere' is not a scan subject" in result.output
    assert "ash scan fs somewhere" in result.output


def test_naming_the_directory_twice_is_refused():
    result = _invoke(["scan", "fs", "a", "--source-dir", "b", *FAILS_FAST])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "Name the directory once" in result.output


def test_the_same_directory_given_twice_is_not_a_conflict():
    result = _invoke(["scan", "fs", "a", "--source-dir", "a", *FAILS_FAST])

    assert "Name the directory once" not in result.output


#: What the refusal adds when a --cli-json-input document gave one of the two names.
DOCUMENT_KEYS = (
    "In a --cli-json-input document they are the keys `path` and `source_dir`"
)


def _document(tmp_path, values: dict) -> str:
    document = tmp_path / "scan.json"
    document.write_text(json.dumps(values), encoding="utf-8")
    return str(document)


@pytest.mark.parametrize(
    ("values", "before", "after"),
    [
        pytest.param(
            {"path": "svc-a", "source_dir": "svc-b"},
            ["scan", "fs"],
            [],
            id="both-keys-of-the-document",
        ),
        pytest.param(
            {"path": "svc-a", "--source-dir": "svc-b"},
            ["scan", "fs"],
            [],
            id="the-path-key-and-the-flag-key",
        ),
        pytest.param(
            {"path": "svc-a", "source_dir": "svc-b"},
            ["scan"],
            [],
            id="both-keys-without-a-subject",
        ),
        pytest.param(
            {"source_dir": "svc-b"},
            ["scan", "fs", "svc-a"],
            [],
            id="a-typed-path-and-the-source_dir-key",
        ),
        pytest.param(
            {"path": "svc-a"},
            ["scan", "fs"],
            ["--source-dir", "svc-b"],
            id="the-path-key-and-a-typed-source-dir",
        ),
    ],
)
def test_a_json_document_that_names_a_second_directory_is_refused(
    engine, tmp_path, values, before, after
):
    # The document is named on this command line, so a directory it names is given
    # there as much as a typed one is. Two names that differ are refused wherever each
    # came from, and neither directory is scanned: only a typed --source-dir used to
    # be compared, so the document's `source_dir` was dropped without a word.
    result = _invoke([*before, "--cli-json-input", _document(tmp_path, values), *after])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "Name the directory once" in result.output
    assert DOCUMENT_KEYS in result.output, result.output
    assert engine.calls == []


def test_a_typed_path_and_source_dir_are_not_told_about_document_keys(engine):
    result = _invoke(["scan", "fs", "a", "--source-dir", "b"])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "Name the directory once" in result.output
    assert DOCUMENT_KEYS not in result.output
    assert engine.calls == []


def test_a_json_document_that_names_one_directory_twice_is_not_a_conflict(
    engine, tmp_path
):
    document = _document(tmp_path, {"path": "svc", "source_dir": "svc"})

    result = _invoke(["scan", "fs", "--cli-json-input", document])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["svc"]


def test_a_null_key_in_a_json_document_names_no_directory(engine, tmp_path):
    # A document reads null as not given, so a `source_dir` key left null beside a
    # filled-in `path` is one name. The skeleton `--generate-cli-skeleton` prints lists
    # `path` alone, null (`source_dir` is deprecated, so the template leaves it out),
    # but a document written from an earlier skeleton still carries `source_dir`, null.
    skeleton = json.loads(_invoke(["scan", "fs", "--generate-cli-skeleton"]).stdout)
    assert skeleton["path"] is None and "source_dir" not in skeleton
    document = _document(tmp_path, {"path": "svc", "source_dir": None})

    result = _invoke(["scan", "fs", "--cli-json-input", document])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["svc"]


def test_a_json_documents_path_is_not_a_second_name_beside_the_variable(
    engine, tmp_path, monkeypatch
):
    # ASH_SOURCE_DIR is ambient, and the document outranks every variable
    # (cli/json_input.py), so the document's `path` names the directory.
    monkeypatch.setenv("ASH_SOURCE_DIR", "/from/env")
    document = _document(tmp_path, {"path": "given"})

    result = _invoke(["scan", "fs", "--cli-json-input", document])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["given"]


class _EngineStub:
    """Stands in for the engine behind ``fs``: records what it was handed."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, *args, **kwargs):
        self.calls.append(kwargs)


@pytest.fixture
def engine(monkeypatch):
    stub = _EngineStub()
    monkeypatch.setattr(scan_group, "run_ash_scan_cli_command", stub)
    return stub


def test_the_path_argument_is_the_source_dir_the_engine_gets(engine):
    result = _invoke(["scan", "fs", "some/dir"])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["some/dir"]
    assert "path" not in engine.calls[0], "the engine has no `path` parameter"


def test_with_no_path_the_environment_variable_still_names_the_directory(
    engine, monkeypatch
):
    monkeypatch.setenv("ASH_SOURCE_DIR", "/from/env")

    result = _invoke(["scan", "fs"])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["/from/env"]
    # The scan still runs on the variable, and it is told once that the variable is
    # deprecated (tests/unit/cli/test_scan_variables_warn_once.py has every case).
    (line,) = _deprecation_lines(result.output)
    assert "ASH_SOURCE_DIR" in line and "ash scan fs <path>" in line, line


def test_the_path_beats_the_environment_variable(engine, monkeypatch):
    monkeypatch.setenv("ASH_SOURCE_DIR", "/from/env")

    result = _invoke(["scan", "fs", "given"])

    assert result.exit_code == 0, result.output
    assert [call["source_dir"] for call in engine.calls] == ["given"]


def test_fs_skeleton_lists_the_path_key():
    result = _invoke(["scan", "fs", "--generate-cli-skeleton"])

    assert result.exit_code == 0, result.output
    skeleton = json.loads(result.stdout)
    assert "path" in skeleton
    # The directory is named with `path`. The deprecated `source_dir` is still read from
    # a document, but the template a document is written from does not list it.
    assert "source_dir" not in skeleton


def test_the_subject_less_form_still_reads_a_skeleton():
    result = _invoke(["scan", "--generate-cli-skeleton"])

    assert result.exit_code == 0, result.output
    assert "path" in json.loads(result.stdout)


def test_every_scan_subject_is_known_to_the_group_and_not_a_non_scan_command():
    from automated_security_helper.express.client import NON_SCAN_SUBCOMMANDS

    import typer.main

    group = typer.main.get_command(app).commands["scan"]

    assert list(group.commands) == ["fs", "workspace"]
    assert list(group.commands) == list(scan_group.SUBJECTS)
    assert not set(group.commands) & set(NON_SCAN_SUBCOMMANDS)


def test_the_command_that_runs_the_form_with_no_subject_is_not_a_subject():
    """It takes every option of the engine, so it is not `fs`; it is kept out of the
    commands every tool lists the subjects from."""
    import typer.main

    group = typer.main.get_command(app).commands["scan"]
    legacy = group.legacy_command()

    assert "legacy" not in group.commands
    assert legacy is not group.commands["fs"]
    taken = {param.name for param in legacy.params}
    assert set(scan_group.WORKSPACE_OPTIONS) <= taken
    assert set(scan_group.WORKSPACE_OPTIONS).isdisjoint(
        {param.name for param in group.commands["fs"].params}
    )
