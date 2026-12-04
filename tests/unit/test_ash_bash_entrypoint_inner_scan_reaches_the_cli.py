# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The scan inside the container accepts what ``./ash`` hands it.

``./ash`` starts the scan in a container with an inner command line and a few ``-e``
variables. Two test files sit on either side of that hand-off:
test_ash_bash_entrypoint_scan_subjects.py pins what the entrypoint hands over, and
tests/unit/cli/test_image_options_name_one_subject.py pins what the CLI refuses. Each
was right on its own while the pair was wrong together: ``./ash scan fs --image app:1``
handed the container ``-e ASH_SOURCE_DIR=/src``, and the CLI refuses an image beside
that variable, so every image scan through the entrypoint stopped on a usage error
inside the container.

Each row here runs the entrypoint with a fake runner, takes the inner ``ash`` argument
list and the ``ASH_*`` variables out of what the runner was given, and runs the CLI
in-process with exactly those, the mounted directories replaced by temporary ones and
the working directory set to the mounted source, where the container starts. A path
given to ``--image-archive``, ``--image-layout`` or ``--cli-json-input`` is handed over
under ``/src``, and the harness maps those paths to its stand-ins. The scan itself is
replaced, so nothing is scanned: a row passes when the CLI does not refuse what it was
handed.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]
ASH_SCRIPT = REPO_ROOT / "ash"
IMAGE = "automated-security-helper:non-root"
IMAGE_REF = "registry.example.com/team/app:1.2.3"

#: What the CLI says when it refuses the variable beside an image.
VARIABLE_REFUSAL = "cannot be combined with ASH_SOURCE_DIR"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.name == "nt",
        reason="bash on Windows runners is the WSL stub; ./ash is the POSIX entrypoint",
    ),
    pytest.mark.skipif(
        shutil.which("bash") is None, reason="the entrypoint under test is bash"
    ),
    pytest.mark.skipif(
        not ASH_SCRIPT.is_file(),
        reason="repository ash entrypoint not present (installed-package layout)",
    ),
]

RECORDING_RUNNER = """#!/bin/bash
echo "FAKE-RUNNER-INVOKED-WITH: $*"
exit 0
"""


@pytest.fixture
def runner(tmp_path):
    path = tmp_path / "fake-oci-runner"
    path.write_text(RECORDING_RUNNER)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    return path


@pytest.fixture
def container(tmp_path, monkeypatch):
    """Stands in for the container: ``/src`` and ``/out`` are temporary directories and
    the working directory is the source one."""
    mounted_source = tmp_path / "mounted-src"
    mounted_output = tmp_path / "mounted-out"
    mounted_source.mkdir()
    mounted_output.mkdir()
    monkeypatch.chdir(mounted_source)
    return {"/src": mounted_source, "/out": mounted_output}


def _entrypoint_run_argv(runner, tmp_path, *words):
    result = subprocess.run(  # nosec B603 B607 - fixed script path, list args, no shell
        [
            "bash",
            str(ASH_SCRIPT),
            "--no-build",
            "--output-dir",
            str(tmp_path / "out"),
            *words,
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env={**os.environ, "OCI_RUNNER": str(runner)},
        timeout=180,
        check=False,
    )
    lines = [
        line
        for line in result.stdout.splitlines()
        if line.startswith("FAKE-RUNNER-INVOKED-WITH: run ")
    ]
    assert len(lines) == 1, result.stdout + result.stderr
    return lines[0].split()


def _variables_given_to_the_container(run_argv):
    """The variables the run line hands the container, by name.

    Read from the runner's own words, the ones before the image: each ``-e`` or
    ``--env`` with its ``NAME=VALUE`` as the next word, or after ``--env=``. A bare
    ``NAME`` hands over the value the name has where the runner starts, the
    environment this process gives the entrypoint, and nothing when it is unset
    there. An ``--env-file`` is refused: what it hands over is not on the run line,
    so a row read past it could pass while the container gets a variable this
    reading never saw.
    """
    given = {}
    words = iter(run_argv[: run_argv.index(IMAGE)])
    for word in words:
        if word in ("-e", "--env"):
            item = next(words, "")
        elif word.startswith("--env="):
            item = word.removeprefix("--env=")
        elif word == "--env-file" or word.startswith("--env-file="):
            raise AssertionError(f"the run line hands over an env file: {run_argv}")
        else:
            continue
        name, equals, value = item.partition("=")
        if equals:
            given[name] = value
        elif name in os.environ:
            given[name] = os.environ[name]
    return given


def _in_the_container(**variables):
    """The environment of a CLI run that has the given ASH_* variables and no other:
    the host's are unset for that run only, because the entrypoint's child, started
    from the same environment, needs them."""
    return {
        **{name: None for name in os.environ if name.startswith("ASH_")},
        "COLUMNS": "400",
        "NO_COLOR": "1",
        **variables,
    }


def _path_inside(word, container):
    """A mount's path, or a path under one, as the stand-in directory holds it; any
    other word as it is."""
    for mount, stand_in in container.items():
        if word == mount:
            return str(stand_in)
        if word.startswith(f"{mount}/"):
            return str(stand_in / word[len(mount) + 1 :])
    return word


def _word_inside(word, container):
    """A word as the container reads it: a path of a mount is the stand-in's, whether it
    is the word or the value after the ``=`` of an ``--option=<path>`` word."""
    option, equals, value = word.partition("=")
    if equals and option.startswith("--"):
        return f"{option}={_path_inside(value, container)}"
    return _path_inside(word, container)


def _scan_inside(run_argv, container):
    """Runs the CLI as the container would: the inner argument list and every
    ``ASH_*`` variable the run line hands over as they are, the mounts' paths, and the
    paths under them, replaced in both by the stand-in directories. Returns the CLI's
    result and the stand-in for the scan."""
    inner = run_argv[run_argv.index(IMAGE) + 1 :]
    assert inner[0] == "ash", inner
    given = _variables_given_to_the_container(run_argv)
    environment = _in_the_container(
        **{
            name: _path_inside(value, container)
            for name, value in given.items()
            if name.startswith("ASH_")
        }
    )
    words = [_word_inside(word, container) for word in inner[1:]]
    with patch("automated_security_helper.cli.scan.run_ash_scan") as scan:
        result = CliRunner().invoke(app, words, env=environment)
    return result, scan


@pytest.mark.parametrize(
    ("words", "reaches_the_scan"),
    [
        pytest.param(["scan", "fs", "--image", IMAGE_REF], True, id="an-image"),
        pytest.param(
            ["scan", "fs", f"--image={IMAGE_REF}"],
            True,
            id="an-image-with-its-value-attached",
        ),
        pytest.param(
            ["scan", "fs", "--image-archive", "image.tar"],
            False,
            id="a-saved-image",
        ),
        pytest.param(
            ["scan", "fs", "--image-layout", "layout"], False, id="an-image-layout"
        ),
        pytest.param(
            ["scan", "--image", IMAGE_REF], True, id="an-image-with-no-subject"
        ),
        pytest.param(
            ["--image", IMAGE_REF], True, id="an-image-with-no-command-at-all"
        ),
        pytest.param(
            [f"scan fs --image {IMAGE_REF}"],
            True,
            id="an-image-in-one-quoted-argument",
        ),
        pytest.param(
            ["scan", "fs", "--cli-json-input", "scan.json"],
            True,
            id="a-document-that-names-an-image",
        ),
        pytest.param(["scan", "fs"], True, id="control-a-directory-scan"),
    ],
)
def test_the_scan_inside_does_not_refuse_what_the_entrypoint_hands_it(
    runner, tmp_path, container, words, reaches_the_scan
):
    if "scan.json" in words:
        (container["/src"] / "scan.json").write_text(
            f'{{"image": ["{IMAGE_REF}"]}}', encoding="utf-8"
        )
    run_argv = _entrypoint_run_argv(runner, tmp_path, *words)

    result, scan = _scan_inside(run_argv, container)

    assert VARIABLE_REFUSAL not in result.output, (run_argv, result.output)
    assert (scan.call_count == 1) is reaches_the_scan, (run_argv, result.output)


def test_an_image_archive_inside_another_scanned_directory_is_read_from_the_mount(
    runner, tmp_path, container
):
    """The archive's host path lies inside the directory ./ash is told to scan, so the
    scan inside is given it under ``/src``, where the mount shows the same file. The
    stand-in for ``/src`` holds the archive as the mount would, and the CLI reads it
    there: a tar to the CLI's check is a block with ``ustar`` at offset 257."""
    host_source = tmp_path / "host-src"
    host_source.mkdir()
    tar_header = bytes(257) + b"ustar\x00" + bytes(249)
    (host_source / "app.tar").write_bytes(tar_header)
    (container["/src"] / "app.tar").write_bytes(tar_header)

    run_argv = _entrypoint_run_argv(
        runner,
        tmp_path,
        "scan",
        "fs",
        str(host_source),
        "--image-archive",
        str(host_source / "app.tar"),
    )
    inner = run_argv[run_argv.index(IMAGE) + 1 :]
    at = inner.index("--image-archive")
    assert inner[at : at + 2] == ["--image-archive", "/src/app.tar"], inner

    result, scan = _scan_inside(run_argv, container)

    assert VARIABLE_REFUSAL not in result.output, (run_argv, result.output)
    assert scan.call_count == 1, (run_argv, result.output)


def test_the_cli_does_refuse_an_image_beside_the_variable(container):
    """The CLI's side of the controls below: the variable the entrypoint used to hand
    an image scan, set the way the container sets it, is refused in the words the rows
    look for, and the scan is never reached."""
    with patch("automated_security_helper.cli.scan.run_ash_scan") as scan:
        result = CliRunner().invoke(
            app,
            ["scan", "fs", "--sandbox", "off", "--image", IMAGE_REF],
            env=_in_the_container(ASH_SOURCE_DIR=str(container["/src"])),
        )

    assert VARIABLE_REFUSAL in result.output, result.output
    assert scan.call_count == 0


@pytest.mark.parametrize(
    ("route", "host_value"),
    [
        pytest.param(["-e", "ASH_SOURCE_DIR=/src"], None, id="e-with-its-value"),
        pytest.param(["--env", "ASH_SOURCE_DIR=/src"], None, id="env-with-its-value"),
        pytest.param(["--env=ASH_SOURCE_DIR=/src"], None, id="env-with-it-attached"),
        pytest.param(["-e", "ASH_SOURCE_DIR"], "/src", id="e-by-name"),
        pytest.param(["--env", "ASH_SOURCE_DIR"], "/src", id="env-by-name"),
    ],
)
def test_the_harness_sees_the_refusal_by_each_route_the_variable_can_take(
    runner, tmp_path, container, monkeypatch, route, host_value
):
    """Control for the rows above: the harness sees the refusal when it is there. The
    variable the entrypoint used to hand an image scan is planted, ahead of the image,
    on the run line the entrypoint gives such a scan, by one route the runner reads,
    and that line goes through the reading the rows use. A bare name takes the value
    set where the runner starts, set here after the entrypoint has run so that the
    entrypoint itself does not read it."""
    run_argv = _entrypoint_run_argv(
        runner, tmp_path, "scan", "fs", "--image", IMAGE_REF
    )
    at = run_argv.index(IMAGE)
    planted = [*run_argv[:at], *route, *run_argv[at:]]
    if host_value is not None:
        monkeypatch.setenv("ASH_SOURCE_DIR", host_value)

    result, scan = _scan_inside(planted, container)

    assert VARIABLE_REFUSAL in result.output, (planted, result.output)
    assert scan.call_count == 0


@pytest.mark.parametrize(
    "route",
    [
        pytest.param(["--env-file", "container.env"], id="separate"),
        pytest.param(["--env-file=container.env"], id="attached"),
    ],
)
def test_the_harness_refuses_a_run_line_that_hands_over_an_env_file(route):
    """What an env file hands the container is not on the run line, so a row read
    past it could pass while the container gets a variable the harness never saw."""
    run_argv = ["run", *route, IMAGE, "ash", "scan", "fs", "--image", IMAGE_REF]

    with pytest.raises(AssertionError, match="env file"):
        _variables_given_to_the_container(run_argv)
