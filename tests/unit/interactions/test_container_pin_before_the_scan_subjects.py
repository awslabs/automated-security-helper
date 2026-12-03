# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A container scan pinned to an ASH release before 3.9 is refused before it builds.

The scan inside the container is ``ash scan fs`` (``ash scan workspace`` for a
workspace scan) whatever spelling started it, and an ASH before 3.9 has neither: its
command line rejects the subject with a usage error, after the whole image was built
for it. A ``--ash-revision-to-install`` shaped like a release tag before v3.9.0 tells
the host so before anything is built, so the scan is refused then, with exit 3 and the
pin named, and no runner command is started. So is a bare major version such as
``v3``, the retired floating tag of that release line, which reads as the first release
of its line: ``v3`` and ``v2`` are refused and ``v4`` is not. The container module
refuses the same pin to a caller that does not come through the scan command, and the
message names ``--no-run``, the way to build the pinned image without a scan. A build
that runs no scan (``--no-run``, ``ash container build --no-run``) takes any revision,
and ``--no-build`` installs none, so neither is refused. A branch, a full commit id,
``LOCAL`` and a version without the ``v`` of a release tag are not judged: only their
build says which ASH they hold.

An image built from such a revision that rejects the command still ends at the usage
error of the scan inside (exit 2 with no results file, reported as exit 3). That
advice names the ``--ash-revision-to-install`` the image was built from, and calls
the refused word a command or an option, since the word a 3.8 image refuses is the
subject ``fs``.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List

import pytest
import typer.main
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.cli.scan_group import ScanTyperGroup
from automated_security_helper.core.enums import RunMode
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process
from automated_security_helper.workspace.plan import WorkspacePlan

pytestmark = pytest.mark.unit

COMMIT = "0123456789abcdef0123456789abcdef01234567"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

#: A directory scan in container mode, building the image first.
_SCAN_FS = (
    "scan",
    "fs",
    "src",
    "--mode",
    "container",
    "--no-progress",
    "--output-dir",
    "out",
)


def _words(output: str) -> str:
    """The console output as plain words: color codes removed and whitespace
    collapsed, so a message wrapped at a narrow console reads as one line."""
    return " ".join(_ANSI.sub("", output).split())


def _refusal(revision: str) -> str:
    """What the refusal of ``revision`` says."""
    return (
        f"--ash-revision-to-install {revision} installs an ASH older than 3.9, which "
        "cannot run the command this ASH starts in the container: `ash scan fs`, or "
        "`ash scan workspace` for a workspace scan. Leave the option out to build the "
        "image from this ASH, pin a revision from this ASH's release line, or add "
        "--no-run to build the pinned image without scanning in it."
    )


def _invoke(*argv: str):
    return CliRunner().invoke(app, list(argv))


@pytest.fixture(autouse=True)
def _no_real_runner(monkeypatch):
    def refuse(cmd_list, check=True, debug=False, shell=False, env=None):
        raise AssertionError(f"a real runner command was attempted: {cmd_list}")

    monkeypatch.setattr(rac, "run_cmd_direct", refuse)


@pytest.fixture(autouse=True)
def _a_scan_directory(monkeypatch, tmp_path):
    """A directory to scan, a runner path that names no program, and none of the
    host's variables that choose the image, the build stage or the runner."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()
    monkeypatch.setattr(
        rac, "_find_runner", lambda _name: "/nonexistent/ash-test/docker"
    )
    monkeypatch.setattr(rac, "_host_is_windows", lambda: False)
    for name in (
        "CI",
        "IsCI",
        "ISCI",
        "CODEBUILD_BUILD_ID",
        "ASH_IMAGE_NAME",
        "ASH_CONFIG",
        "ASH_SCANNERS",
        "ASH_SOURCE_DIR",
        "OCI_RUNNER",
        "OCI_RUNNER_WRAPPER",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def container_calls(monkeypatch) -> List[Dict[str, Any]]:
    """Each call the scan makes into run_ash_container, which does not run.

    The stand-in answers as a refusal before any container does, so a scan that
    reaches it ends there with that refusal's exit code, 1, having built and run
    nothing.
    """
    calls: List[Dict[str, Any]] = []

    def stand_in(**kwargs):
        calls.append(kwargs)
        return rac._not_started(
            create_completed_process(args=[], returncode=1, stdout="", stderr="")
        )

    monkeypatch.setattr(ras, "run_ash_container", stand_in)
    return calls


@pytest.fixture
def commands(monkeypatch, tmp_path) -> List[List[str]]:
    """Every runner command the real container path starts, recorded and answered
    with success: the build of a packaged Dockerfile, then the run."""
    seen: List[List[str]] = []

    def record(cmd_list, check=True, debug=False, shell=False, env=None):
        cmd = [str(item) for item in cmd_list if item is not None]
        seen.append(cmd)
        return create_completed_process(args=cmd, returncode=0, stdout="", stderr="")

    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "Dockerfile").write_text("FROM scratch AS non-root\n", encoding="utf-8")
    monkeypatch.setattr(rac, "ASH_ASSETS_DIR", assets)
    # Not the host's: a non-root stage built as UID 0 is refused before the build.
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(rac, "_runner_supports_buildx", lambda _runner: False)
    monkeypatch.setattr(rac, "run_cmd_direct", record)
    return seen


@pytest.mark.parametrize(
    "revision",
    [
        pytest.param("v3.7.0", id="v3.7.0"),
        pytest.param("v3.8.0", id="v3.8.0"),
        pytest.param("v3.0.0-beta", id="a-pre-release-of-an-older-line"),
        pytest.param("v2.0.0", id="an-older-major"),
        pytest.param("v3", id="the-retired-floating-major-tag"),
        pytest.param("v2", id="an-older-floating-major-tag"),
    ],
)
def test_a_scan_pinned_to_a_release_tag_before_3_9_is_refused_before_the_build(
    revision, container_calls
):
    result = _invoke(*_SCAN_FS, "--ash-revision-to-install", revision)

    assert result.exit_code == 3, result.output
    assert container_calls == [], "the scan went on to build the image and run it"
    assert _refusal(revision) in _words(result.output)


def test_a_scan_pinned_to_v3_8_0_starts_no_runner_command(commands):
    """The whole path, with no stand-in for the container module: the refusal
    comes before the build, so neither the build nor the run is started."""
    result = _invoke(*_SCAN_FS, "--ash-revision-to-install", "v3.8.0")

    assert result.exit_code == 3, result.output
    assert commands == [], "a runner command was started for a pin that cannot scan"
    assert _refusal("v3.8.0") in _words(result.output)


@pytest.mark.parametrize(
    "revision",
    [
        pytest.param("v3.9.0", id="v3.9.0"),
        pytest.param("v3.9.0-rc1", id="a-pre-release-of-3.9"),
        pytest.param("v3.10.0", id="a-later-minor-compared-as-a-number"),
        pytest.param("v4.0.0", id="a-later-major"),
        pytest.param("LOCAL", id="LOCAL"),
        pytest.param("main", id="a-branch"),
        pytest.param("release/v3.8.0", id="a-branch-whose-name-holds-a-tag"),
        pytest.param("3.8.0", id="a-version-without-the-v"),
        pytest.param(COMMIT, id="a-full-commit-id"),
        pytest.param("v4", id="a-later-floating-major-tag"),
        pytest.param("v10", id="a-floating-major-tag-compared-as-a-number"),
        pytest.param("v" + "9" * 5000, id="a-number-too-long-to-be-a-tag"),
    ],
)
def test_any_other_revision_goes_on_to_the_build(revision, container_calls):
    """Control: only a release tag before v3.9.0, or the floating major tag of an
    earlier line, is judged. A tag is compared as numbers, a pre-release keeps the
    line of its release, and neither a name that only holds a tag nor a version
    without the ``v`` of ASH's release tags is one. A number too long to be read as
    a version is not judged either, and does not stop the scan with a traceback."""
    result = _invoke(*_SCAN_FS, "--ash-revision-to-install", revision)

    [call] = container_calls
    assert call["ash_revision_to_install"] == revision
    assert (call["build"], call["run"]) == (True, True)
    assert result.exit_code == 1, result.output
    assert "installs an ASH older than" not in _words(result.output)


@pytest.mark.parametrize(
    ("argv", "build", "run"),
    [
        pytest.param((*_SCAN_FS, "--no-run"), True, False, id="scan-fs-no-run"),
        pytest.param(
            ("container", "build", "--no-run"),
            True,
            False,
            id="container-build-no-run",
        ),
        pytest.param((*_SCAN_FS, "--no-build"), False, True, id="scan-fs-no-build"),
    ],
)
def test_a_pin_before_3_9_is_taken_where_no_scan_runs_the_image_it_builds(
    argv, build, run, container_calls
):
    """Control: a build that runs no scan takes any revision, as the pages that
    build an image from a pinned release need, and --no-build installs none."""
    result = _invoke(*argv, "--ash-revision-to-install", "v3.8.0")

    [call] = container_calls
    assert call["ash_revision_to_install"] == "v3.8.0"
    assert (call["build"], call["run"]) == (build, run)
    assert "installs an ASH older than" not in _words(result.output)


@pytest.mark.parametrize(
    "argv",
    [
        pytest.param(("container", "build"), id="container-build-that-scans"),
        pytest.param(
            (
                "--source-dir",
                "src",
                "--mode",
                "container",
                "--no-progress",
                "--output-dir",
                "out",
            ),
            id="bare-ash",
        ),
        pytest.param(
            (
                "scan",
                "--source-dir",
                "src",
                "--mode",
                "container",
                "--no-progress",
                "--output-dir",
                "out",
            ),
            id="scan-without-a-subject",
        ),
    ],
)
def test_every_command_that_scans_in_the_image_refuses_the_pin(argv, container_calls):
    """The container is given ``ash scan fs`` whatever spelling started the scan, so
    each spelling is refused the same way, and so is ``ash container build`` without
    --no-run, which scans once it has built."""
    result = _invoke(*argv, "--ash-revision-to-install", "v3.8.0")

    assert result.exit_code == 3, result.output
    assert container_calls == [], "the scan went on to build the image and run it"
    assert _refusal("v3.8.0") in _words(result.output)


def test_a_workspace_scan_pinned_before_3_9_is_refused_too(
    tmp_path, container_calls, capsys
):
    """A workspace scan gives the container ``ash scan workspace``, which an ASH
    before 3.9 lacks as well."""
    source = tmp_path / "src"
    plan = WorkspacePlan(
        workspace_file=(source / "dev.code-workspace").as_posix(),
        workspace_root=source.as_posix(),
        projects=[],
    )
    opts = ras.ScanOptions(
        source_dir=source,
        output_dir=tmp_path / "out",
        workspace_plan=plan,
        mode=RunMode.container,
        ash_revision_to_install="v3.8.0",
    )

    with pytest.raises(SystemExit) as ended:
        ras._run_container_mode(opts, logger=logging.getLogger(__name__))

    assert ended.value.code == 3
    assert container_calls == [], "the scan went on to build the image and run it"
    captured = capsys.readouterr()
    assert _refusal("v3.8.0") in _words(captured.out + "\n" + captured.err)


@pytest.mark.parametrize(
    ("revision", "line"),
    [
        pytest.param("v3.9.0", (3, 9), id="a-release-tag"),
        pytest.param("v3.10.2", (3, 10), id="a-minor-compared-as-a-number"),
        pytest.param("v3.9.0-rc1", (3, 9), id="a-pre-release-keeps-its-release-line"),
        pytest.param("v3", (3, 0), id="the-retired-floating-major-tag"),
        pytest.param("v2", (2, 0), id="an-older-floating-major-tag"),
        pytest.param("v4", (4, 0), id="a-later-floating-major-tag"),
        pytest.param("v10", (10, 0), id="a-floating-major-tag-compared-as-a-number"),
        pytest.param("3", None, id="a-major-without-the-v"),
        pytest.param("v", None, id="a-v-alone"),
        pytest.param("v3x", None, id="a-major-and-a-suffix"),
        pytest.param("v3.x", None, id="a-major-and-a-word"),
        pytest.param("main", None, id="a-branch"),
        pytest.param("LOCAL", None, id="LOCAL"),
        pytest.param(COMMIT, None, id="a-full-commit-id"),
        pytest.param("v12345", None, id="a-major-of-five-digits"),
        pytest.param("v" + "9" * 5000, None, id="a-number-too-long-to-be-a-tag"),
    ],
)
def test_the_release_line_a_revision_names(revision, line):
    """The line a pin is judged by: a release tag's own, and for a bare major version
    the first release of that line. Anything else names none, and is not judged."""
    assert rac._release_line(revision) == line


@pytest.mark.parametrize(
    ("build", "run", "revision", "refused"),
    [
        pytest.param(True, True, "v3.8.0", True, id="a-build-that-scans"),
        pytest.param(True, True, "v3", True, id="a-floating-major-before-the-line"),
        pytest.param(True, False, "v3.8.0", False, id="a-build-with-no-run"),
        pytest.param(False, True, "v3.8.0", False, id="a-run-with-no-build"),
        pytest.param(True, True, "v3.9.0", False, id="the-first-release-with-subjects"),
        pytest.param(True, True, "v4", False, id="a-later-floating-major"),
        pytest.param(True, True, None, False, id="no-pin"),
    ],
)
def test_the_revision_refusal_judges_only_a_build_that_scans(
    build, run, revision, refused
):
    refusal = rac.container_revision_refusal(
        build=build, run=run, ash_revision_to_install=revision
    )

    if not refused:
        assert refusal is None
        return
    assert refusal is not None
    code, message = refusal
    assert code == 3
    assert message == _refusal(revision)
    assert "--no-run" in message


def test_a_container_run_pinned_before_3_9_is_refused_by_the_container_module(
    commands, capsys
):
    """A caller that reaches the container module without the scan command (a library
    call, a tool that starts the container itself) is refused the way the scan
    command is: nothing is built, and the result says no container was started."""
    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        ash_revision_to_install="v3.8.0",
    )

    assert result.returncode == 3
    assert rac.container_was_started(result) is False
    assert commands == [], "a runner command was started for a pin that cannot scan"
    assert _refusal("v3.8.0") in _words(capsys.readouterr().out)


def test_a_container_build_pinned_before_3_9_with_no_run_is_taken_by_the_module(
    commands, capsys
):
    """Control: ``run=False`` builds the image and starts nothing in it, so the pin is
    taken and the one runner command is the build."""
    result = rac.run_ash_container(
        build=True, run=False, ash_revision_to_install="v3.8.0"
    )

    assert result.returncode == 0
    assert rac.container_was_started(result) is True
    assert len(commands) == 1 and "build" in commands[0], commands
    assert "installs an ASH older than" not in _words(capsys.readouterr().out)


#: The command the stand-in container was given: the subject an ASH before 3.9
#: lacks, and no mark of a newer ASH.
_INNER = (
    "/nonexistent/ash-test/docker",
    "run",
    "--rm",
    "automated-security-helper:non-root",
    "ash",
    "scan",
    "fs",
    "/src",
    "--output-dir",
    "/out",
)

#: The rebuild advice of a run whose image no pin built, as it was before.
_REBUILD = (
    "Rebuild the image from this ASH (run without --no-build, or rebuild the image "
    "ASH_IMAGE_NAME names)."
)

#: The cause when no mark names the refused word.
_A_COMMAND_OR_OPTION = (
    "the image may be from an older ASH that does not accept a command or option "
    "this ASH passes it"
)


def _rebuild_from(revision: str) -> str:
    """The rebuild advice of a run whose image ``revision`` built."""
    return (
        f"Rebuild the image from this ASH: --ash-revision-to-install {revision} built "
        "it, so leave the option out, or pin a revision from this ASH's release line."
    )


@pytest.fixture
def usage_error(monkeypatch) -> Dict[str, Any]:
    """The container starts and exits 2 without a results file, which is how an
    older ASH's command line rejects the arguments it was given."""
    seen: Dict[str, Any] = {"args": list(_INNER), "calls": []}

    def stand_in(**kwargs):
        seen["calls"].append(kwargs)
        return create_completed_process(
            args=list(seen["args"]),
            returncode=2,
            stdout="",
            stderr="Usage: ash ...\n",
        )

    monkeypatch.setattr(ras, "run_ash_container", stand_in)
    return seen


@pytest.mark.parametrize(
    "revision",
    [
        pytest.param("main", id="a-branch"),
        pytest.param("release/3.8", id="a-branch-of-an-older-line"),
    ],
)
def test_the_usage_error_names_the_pin_the_image_was_built_from(revision, usage_error):
    """Not a release tag, so not refused up front: the image is built, rejects the
    command, and the advice names the pin and says what to pin instead, not only to
    run without --no-build, which this run already did."""
    result = _invoke(*_SCAN_FS, "--ash-revision-to-install", revision)

    [call] = usage_error["calls"]
    assert call["build"] is True
    assert result.exit_code == 3, result.output
    words = _words(result.output)
    assert _rebuild_from(revision) in words
    assert _A_COMMAND_OR_OPTION in words
    assert _REBUILD not in words


def test_the_usage_error_names_the_mark_and_the_pin(usage_error):
    """A mark a newer ASH passes is still named as the cause, and the pin that
    built the image as the remedy."""
    usage_error["args"] = [*_INNER, rac.CONFIG_FROM_SCANNED_REPOSITORY_FLAG]

    result = _invoke(*_SCAN_FS, "--ash-revision-to-install", "main")

    assert result.exit_code == 3, result.output
    words = _words(result.output)
    assert (
        "the image was built from an older ASH that does not accept "
        f"{rac.CONFIG_FROM_SCANNED_REPOSITORY_FLAG}, which this ASH passes it"
    ) in words
    assert _rebuild_from("main") in words


def test_without_a_pin_the_usage_error_calls_the_refused_word_a_command_or_option(
    usage_error,
):
    """The word an image before 3.9 refuses is the subject ``fs``, not an option."""
    result = _invoke(*_SCAN_FS, "--no-build")

    assert result.exit_code == 3, result.output
    words = _words(result.output)
    assert _A_COMMAND_OR_OPTION in words
    assert _REBUILD in words
    assert "--ash-revision-to-install" not in words


@pytest.mark.parametrize(
    "argv",
    [
        pytest.param(("--ash-revision-to-install", "LOCAL"), id="LOCAL-is-this-ash"),
        pytest.param(
            ("--no-build", "--ash-revision-to-install", "main"),
            id="no-build-installs-no-pin",
        ),
    ],
)
def test_a_pin_that_built_no_image_of_another_ash_is_not_named(argv, usage_error):
    """Control: LOCAL builds this ASH's own source tree, and --no-build builds
    nothing, so neither image was built from a pin, and the advice is the rebuild it
    gives with none."""
    result = _invoke(*_SCAN_FS, *argv)

    assert result.exit_code == 3, result.output
    words = _words(result.output)
    assert _REBUILD in words
    assert "built it, so leave the option out" not in words


#: What the help of a scan's --ash-revision-to-install says about the revision.
_PIN_HELP = (
    "A scan needs one from this ASH's release line: the scan inside the container is "
    "`ash scan fs` or `ash scan workspace`, which an ASH before 3.9 does not have, "
    "and a release tag before v3.9.0 is refused before the image is built."
)


@pytest.mark.parametrize(
    "path",
    [(), ("scan",), ("scan", "fs"), ("scan", "workspace")],
    ids=["ash", "ash scan", "ash scan fs", "ash scan workspace"],
)
def test_the_pin_help_of_a_scan_names_the_release_line_it_needs(path):
    """Every command that scans takes the option from one definition, so each one's
    help says which revisions its scan can run.

    The ``scan`` group takes no options of its own: ``ash scan --help`` is the help of
    the command the form with no subject runs, which ``resolve_command`` hands it, so
    the option is read from that command, as that help reads it."""
    command = typer.main.get_command(app)
    for name in path:
        command = command.commands[name]
    if isinstance(command, ScanTyperGroup):
        command = command.legacy_command()
    [option] = [
        param for param in command.params if param.name == "ash_revision_to_install"
    ]

    assert _PIN_HELP in " ".join((option.help or "").split())


#: What the help of `ash container build`'s --ash-revision-to-install says about the
#: revision: the build also scans in the image it builds unless --no-run is given.
_BUILD_PIN_HELP = (
    "Without `--no-run` the build also runs a scan, which needs one from this ASH's "
    "release line: the scan inside the container is `ash scan fs` or "
    "`ash scan workspace`, which an ASH before 3.9 does not have, and a release tag "
    "before v3.9.0 is refused before the image is built. With `--no-run` the image "
    "is built from such a tag, since no scan runs in it."
)


def test_the_pin_help_of_container_build_names_the_refusal_and_no_run():
    """`ash container build` declares the option itself, and without --no-run it
    scans in the image it builds, so its help says a release tag before v3.9.0 is
    refused for that scan and that --no-run takes one."""
    command = typer.main.get_command(app)
    for name in ("container", "build"):
        command = command.commands[name]
    [option] = [
        param for param in command.params if param.name == "ash_revision_to_install"
    ]

    assert _BUILD_PIN_HELP in " ".join((option.help or "").split())
