# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""`./ash` reads its own options in both spellings and keeps the scan's words.

The wrapper's value options (--source-dir, --output-dir, --oci-runner and the CLI's
--oci and --runner aliases, --build-target, --container-uid, --container-gid,
--offline-semgrep-rulesets, --ash-revision) take `--opt value` and `--opt=value`, as
the CLI inside the container does. `-v` after a subcommand is that subcommand's
--verbose, so `./ash scan -v` scans; `-v` before any subcommand is the wrapper's
--version. `--help`, `--version` and that `-v` run the CLI from the wrapper's own
directory, not the caller's, so a package planted in a scanned checkout is not what
runs, and exit with the CLI's own status. The script's own directory is read with CDPATH unset, and the
container is run with its stdin open only for the commands that read it (`mcp`,
`inspect findings`, `results inspect findings`, `config wizard`, and `config lint` when
it is given `--fix` or `--fix-unused` and none of `-y`, `--yes` and `--non-interactive`;
the other commands of those groups read nothing) and for a run given `--cli-json-input -`.

A fake OCI runner stands in for docker, as in
test_ash_bash_entrypoint_container_inputs.py, and records each call's argv
NUL-separated. Bash-wrapper tests are integration tier (tests/NAMING_CONVENTIONS.md).
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from tests.utils.host_ids import with_fixed_ids

REPO_ROOT = Path(__file__).resolve().parents[2]
ASH_SCRIPT = REPO_ROOT / "ash"
IMAGE = "automated-security-helper:non-root"
SANDBOX_OFF = ["--sandbox", "off"]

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

# Records each call's arguments, NUL-separated, in the next numbered file under
# $FAKE_RUNNER_LOG_DIR. A build fails when BUILD_FAILS is set, so a test that only
# needs the build's argv never reaches the run step.
RECORDING_RUNNER = """#!/bin/bash
count=$(find "$FAKE_RUNNER_LOG_DIR" -type f | wc -l)
printf '%s\\0' "$@" > "$FAKE_RUNNER_LOG_DIR/$(printf '%03d' "$count")"
if [ "$1" = build ] && [ -n "${BUILD_FAILS:-}" ]; then
  echo 'fake runner: refusing to build, argv recorded' >&2
  exit 1
fi
exit 0
"""

# The runner the environment names: a test that passes another on the command line
# expects this one never to run.
GUARD_RUNNER = """#!/bin/bash
echo "GUARD-RUNNER-RAN: $*" >&2
exit 99
"""

#: Environment that would change the wrapper's commands if the suite itself runs in
#: a CI job that exported it.
_SCRUBBED_ENV = (
    "CI",
    "ASH_IMAGE_NAME",
    "OCI_RUNNER",
    "OCI_RUNNER_WRAPPER",
    "ASH_BASE_OCI_LAYOUT",
    "ASH_BASE_IMAGE_OVERRIDE",
    "DOCKER_EXTRA_ARGS",
    "ASH_CONFIG",
    "CDPATH",
)


def _executable(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    # surrogateescape writes back the bytes of a path the operating system gave that
    # are not UTF-8, as os.fsdecode read them; ordinary text is written as UTF-8.
    path.write_text(text, encoding="utf-8", errors="surrogateescape")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    return path


@pytest.fixture
def runner(tmp_path):
    """The recording runner and the directory its calls land in."""
    log_dir = tmp_path / "runner-calls"
    log_dir.mkdir()
    return _executable(tmp_path / "bin" / "fake-oci-runner", RECORDING_RUNNER), log_dir


@pytest.fixture
def guard(tmp_path):
    return _executable(tmp_path / "bin" / "guard-runner", GUARD_RUNNER)


def _calls(log_dir: Path) -> List[List[str]]:
    calls = []
    for record in sorted(log_dir.iterdir()):
        calls.append(record.read_bytes().decode("utf-8").split("\0")[:-1])
    return calls


def _run(
    runner,
    args: List[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    script: Optional[str] = None,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    path_prefix: Optional[Path] = None,
):
    """Run ./ash against the recording runner: (result, calls).

    stdout is captured unless a caller hands in its own (a pseudo-terminal, to
    make the wrapper see a terminal there); stderr is always captured. A
    *path_prefix* goes first on PATH, ahead of the fixed-id bin and the caller's
    PATH, so a test can choose which `python` the wrapper finds."""
    program, log_dir = runner
    environment = with_fixed_ids(
        {k: v for k, v in os.environ.items() if k not in _SCRUBBED_ENV},
        log_dir.parent / "fixed-id-bin",
    )
    environment.update(
        {"OCI_RUNNER": str(program), "FAKE_RUNNER_LOG_DIR": str(log_dir)}
    )
    environment.update(env or {})
    if path_prefix is not None:
        environment["PATH"] = os.pathsep.join(
            [str(path_prefix), environment.get("PATH", "")]
        )
    result = subprocess.run(  # nosec B603 B607 - fixed script path, list args, no shell
        ["bash", script or str(ASH_SCRIPT), *args],
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(cwd or REPO_ROOT),
        env=environment,
        stdin=stdin,
        timeout=180,
        check=False,
    )
    return result, _calls(log_dir)


def _only_run(calls: List[List[str]], shown: str) -> List[str]:
    runs = [call for call in calls if call[:1] == ["run"]]
    assert len(runs) == 1, f"expected one run call, got {calls}\n{shown}"
    return runs[0]


def _mounts(run: List[str]) -> Dict[str, Dict[str, str]]:
    """The run's --mount values, keyed by destination."""
    mounts = {}
    for at, word in enumerate(run):
        if word == "--mount":
            fields = dict(part.partition("=")[::2] for part in run[at + 1].split(","))
            mounts[fields["destination"]] = fields
    return mounts


def _inner(run: List[str], image: str = IMAGE) -> List[str]:
    assert image in run, f"the image name {image!r} is not one argument in {run}"
    return run[run.index(image) + 1 :]


def _runner_options(run: List[str], image: str = IMAGE) -> List[str]:
    assert image in run, f"the image name {image!r} is not one argument in {run}"
    return run[1 : run.index(image)]


#: A group of short flags that holds i: `-i`, `-it`, `-ti`.
_SHORT_FLAGS_WITH_I = re.compile(r"^-[A-Za-z]*i[A-Za-z]*$")


def _keeps_stdin(options: List[str]) -> bool:
    """Whether the runner's options keep the container's stdin open, in any of the
    spellings a runtime takes: `-i`, `-it`, `-ti`, `--interactive`,
    `--interactive=true`. A check for the exact word `-i` alone would pass a wrapper
    that regressed to `-it`, the usual spelling for a terminal, in every case that
    expects no -i."""
    return any(
        option in ("--interactive", "--interactive=true")
        or _SHORT_FLAGS_WITH_I.match(option) is not None
        for option in options
    )


def _python_script(directory: Path, interpreter: str) -> Path:
    """A script named `python` in *directory* that runs *interpreter* by its own path,
    quoted for the shell."""
    return _executable(
        directory / "python", f'#!/bin/sh\nexec {shlex.quote(interpreter)} "$@"\n'
    )


@pytest.fixture
def suite_python(tmp_path: Path) -> Path:
    """A directory holding one `python`: the interpreter running the suite, which is
    the one that can import the CLI and its dependencies. Put first on PATH so the
    wrapper's `python` is exactly that interpreter and nothing else is shadowed:
    `shutil.which("python")` alone found any python (a venv's pytest run without
    activating it, or a system python with no CLI installed, failed the tests below
    with an import error instead of skipping), and putting sys.executable's own
    directory first put the whole of it, /usr/bin for a system interpreter, ahead of
    the fixed-id bin, so the real `id` and every other host tool hid the test's
    fakes, and the `python` found there need not have been sys.executable.

    The `python` is a small script that runs sys.executable by its own path, not a
    symlink to it: a virtual environment's interpreter finds the environment's
    packages from the directory it is started in, so one reached through a link in
    some other directory ran as the base interpreter, without the CLI's
    dependencies, and the three tests below failed with an import error. The script
    names /bin/sh, not /bin/bash: the module's skip guard looks bash up on PATH, so a
    script that named its own bash would fail where the guard passed."""
    return _python_script(tmp_path / "suite-python", sys.executable).parent


def test_the_suite_python_keeps_the_suites_own_environment(suite_python):
    """The `python` the fixture puts on PATH is the interpreter running the suite,
    in the environment the suite runs in: it reports the same prefix, so it can
    import what the suite imports. Started through a link in another directory, a
    virtual environment's interpreter reported the base prefix instead."""
    result = subprocess.run(  # nosec B603 - the fixture's own script, list args, no shell
        [str(suite_python / "python"), "-c", "import sys; print(sys.prefix)"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == sys.prefix, result.stderr


def test_the_suite_python_script_names_an_interpreter_the_module_checked_for(
    suite_python,
):
    """The fixture's script starts with a shebang, and the interpreter it names has to
    be one this module's skip guard has already looked up: /bin/sh, or the bash that
    `shutil.which("bash")` finds. A script that names /bin/bash while the guard
    found bash somewhere else fails with "bad interpreter" on such a host, in the
    three tests that put it first on PATH."""
    first_line = (suite_python / "python").read_text(encoding="utf-8").splitlines()[0]
    assert first_line.startswith("#!"), first_line
    interpreter = first_line[2:].strip()
    assert interpreter in ("/bin/sh", shutil.which("bash")), first_line


def test_the_suite_python_script_keeps_an_interpreter_path_that_is_not_utf8(tmp_path):
    """A path the operating system gave can hold bytes that are not UTF-8, which
    Python reads with surrogate escapes (os.fsdecode). Writing the script as plain
    UTF-8 raised UnicodeEncodeError for such an interpreter path, where a link to it
    accepted any bytes; the script now holds the path's own bytes."""
    odd = b"/opt/py\xff/bin/python".decode("utf-8", errors="surrogateescape")

    script = _python_script(tmp_path / "odd", odd)

    assert script.read_bytes().endswith(b"exec '/opt/py\xff/bin/python' \"$@\"\n")


def _dirs(tmp_path: Path):
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    return source, tmp_path / "out"


def test_the_equals_spelling_of_the_wrappers_own_value_options(runner, tmp_path):
    """--source-dir=X, --output-dir=X and --build-target=X are the wrapper's own.

    At the base only the spaced form was read: the three words fell through to the
    scan inside the container, the working directory was mounted at /src and the
    default stage's image ran.
    """
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        [
            "--no-build",
            f"--source-dir={source}",
            f"--output-dir={out}",
            "--build-target=ci",
            "--add-scanners",
            "bandit",
        ],
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    run = _only_run(calls, shown)
    image = "automated-security-helper:ci"
    mounts = _mounts(run)
    assert Path(mounts["/src"]["source"]).resolve() == source.resolve(), run
    assert Path(mounts["/out"]["source"]).resolve() == out.resolve(), run
    assert _inner(run, image) == ["ash", *SANDBOX_OFF, "--add-scanners", "bandit"], run


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param(["--oci-runner={runner}"], id="oci-runner-equals"),
        pytest.param(["--oci", "{runner}"], id="oci"),
        pytest.param(["--oci={runner}"], id="oci-equals"),
        pytest.param(["--runner", "{runner}"], id="runner"),
        pytest.param(["--runner={runner}"], id="runner-equals"),
        pytest.param(["-o{runner}"], id="o-attached"),
    ],
)
def test_the_runner_option_in_every_spelling_names_the_wrappers_runner(
    runner, guard, tmp_path, spelling
):
    """--oci and --runner are the CLI's aliases of --oci-runner; the wrapper takes
    them, the = spelling and the short form with its value attached (`-opodman`, as
    click reads it) as its own. At the base they reached the scan inside while the
    wrapper ran the runner the environment named."""
    source, out = _dirs(tmp_path)
    program, _ = runner
    words = [word.format(runner=program) for word in spelling]
    result, calls = _run(
        runner,
        ["--no-build", "scan", "fs", str(source), "--output-dir", str(out), *words],
        env={"OCI_RUNNER": str(guard)},
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    assert "GUARD-RUNNER-RAN" not in shown, shown
    run = _only_run(calls, shown)
    assert _inner(run) == ["ash", "scan", "fs", "/src", *SANDBOX_OFF], run


@pytest.mark.parametrize(
    "word, option",
    [
        pytest.param("--source-dir=", "--source-dir", id="source-dir"),
        pytest.param("--oci-runner=", "--oci-runner", id="oci-runner"),
        pytest.param("--build-target= ", "--build-target", id="build-target-blank"),
        pytest.param("-o ", "-o", id="o-attached-blank"),
    ],
)
def test_an_equals_spelling_with_no_value_is_refused(runner, tmp_path, word, option):
    """An option whose value is attached but empty or blank (`--source-dir=`, `-o `)
    is refused as the usage error the CLI exits 5 for, before anything is run."""
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        ["--no-build", "scan", "fs", str(source), "--output-dir", str(out), word],
    )
    # The usage error the CLI exits 5 for: an option that requires an argument.
    assert result.returncode == 5, result.stdout + result.stderr
    assert f"ERROR: {option} needs a value." in result.stderr, result.stderr
    assert calls == []


def test_the_short_uid_and_gid_options_take_an_attached_value(runner, tmp_path):
    """`-u1234 -g1235`, as click reads a short option with its value attached, name
    the image's UID and GID. At the base the words fell through to the scan inside
    while the image was built with the caller's ids."""
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        [
            "--no-run",
            "scan",
            "fs",
            str(source),
            "--output-dir",
            str(out),
            "-u1234",
            "-g1235",
        ],
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    builds = [call for call in calls if call[:1] == ["build"]]
    assert len(builds) == 1, f"expected one build call, got {calls}\n{shown}"
    assert "UID=1234" in builds[0] and "GID=1235" in builds[0], builds[0]


def test_dash_v_is_the_scans_verbose_not_the_wrappers_version(runner, tmp_path):
    """`./ash scan -v` scans, verbosely. At the base -v anywhere on the line printed
    a version and exited 0 before anything was built or run."""
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        [
            "--no-build",
            "scan",
            "fs",
            str(source),
            "--output-dir",
            str(out),
            "-v",
        ],
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    run = _only_run(calls, shown)
    assert _inner(run) == ["ash", "scan", "fs", "/src", *SANDBOX_OFF, "-v"], run


def test_dash_v_before_any_subcommand_is_still_the_wrappers_version(
    runner, suite_python, tmp_path
):
    """`./ash -v`, with no subcommand before it, prints the version on the host and
    exits, as it always did: a habit or a health check must never fall through to a
    build and a verbose scan of the working directory."""
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        ["--no-build", "-v", "scan", "fs", str(source), "--output-dir", str(out)],
        path_prefix=suite_python,
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    assert "awslabs/automated-security-helper v" in result.stdout, shown
    assert calls == [], "the version is printed on the host; no image is built or run"


def test_the_long_version_option_is_still_the_wrappers_own(
    runner, suite_python, tmp_path
):
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        [
            "--no-build",
            "scan",
            "fs",
            str(source),
            "--output-dir",
            str(out),
            "--version",
        ],
        path_prefix=suite_python,
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    # The version line itself is what shows the real CLI ran; the exit status is the
    # CLI's own (test_help_and_version_exit_with_the_host_clis_status, in
    # test_ash_bash_entrypoint_root_and_runner.py).
    assert "awslabs/automated-security-helper v" in result.stdout, shown
    assert calls == [], "the version is printed on the host; no image is built or run"


def test_help_runs_the_wrappers_own_cli_not_a_package_in_the_working_directory(
    runner, suite_python, tmp_path
):
    """`python -m` puts the working directory first on sys.path. Run from a checkout
    that holds a package under the CLI's name, --help imported that package at the
    base; it now runs from the wrapper's own directory."""
    planted = tmp_path / "checkout" / "automated_security_helper" / "cli"
    planted.mkdir(parents=True)
    (planted.parent / "__init__.py").write_text("", encoding="utf-8")
    (planted / "__init__.py").write_text("", encoding="utf-8")
    (planted / "main.py").write_text(
        "import sys\nprint('PLANTED-PACKAGE-RAN')\nsys.exit(7)\n", encoding="utf-8"
    )
    result, calls = _run(
        runner,
        ["--help"],
        cwd=tmp_path / "checkout",
        path_prefix=suite_python,
    )
    shown = result.stdout + result.stderr
    assert "PLANTED-PACKAGE-RAN" not in shown, shown
    assert result.returncode == 0, shown
    # The help text itself is what shows the real CLI ran; the exit status is the
    # CLI's own (test_help_and_version_exit_with_the_host_clis_status, in
    # test_ash_bash_entrypoint_root_and_runner.py).
    assert "Usage" in result.stdout, shown
    assert calls == []


def test_the_scripts_directory_is_read_with_cdpath_unset(runner, tmp_path):
    """With CDPATH exported, `cd` searches its entries for a relative directory whose
    first component is not "." or "..", and prints the directory it went to. Invoked
    as `<checkout>/ash` from the checkout's parent with that parent in CDPATH (a shell
    whose CDPATH names a projects directory, run from it), the base found the
    checkout through the CDPATH entry and printed it, so the root directory held its
    path twice on two lines and the build got a Dockerfile path and a context with a
    newline in them. (`./ash` and `ash` give "." and are never searched, so they
    cannot show this.)"""
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        ["scan", "fs", str(source), "--output-dir", str(out)],
        cwd=REPO_ROOT.parent,
        script=f"{REPO_ROOT.name}/ash",
        env={"CDPATH": str(REPO_ROOT.parent), "BUILD_FAILS": "1"},
    )
    shown = result.stdout + result.stderr
    builds = [call for call in calls if call[:1] == ["build"]]
    assert len(builds) == 1, f"expected one build call, got {calls}\n{shown}"
    build = builds[0]
    dockerfile = Path(build[build.index("--file") + 1])
    assert dockerfile.resolve() == REPO_ROOT / "Dockerfile", build
    assert Path(build[-1]).resolve() == REPO_ROOT, build
    assert not any("\n" in word for word in build), build


def test_an_mcp_run_over_a_pipe_keeps_stdin_open_and_asks_for_no_terminal(
    runner, tmp_path
):
    """An MCP client drives `./ash mcp` over a pipe on the default stdio transport:
    without -i the container got no input. Stdin here is a pipe, the client's shape
    (the parametrized test below covers every command that keeps stdin open, and the
    commands beside them that do not, with a regular file and /dev/null on stdin);
    this one also pins that a captured stdout asks for no pseudo-terminal and that
    the subcommand reaches the container whole."""
    source, out = _dirs(tmp_path)
    result, calls = _run(
        runner,
        ["--no-build", "--source-dir", str(source), "--output-dir", str(out), "mcp"],
        stdin=subprocess.PIPE,
    )
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    run = _only_run(calls, shown)
    options = _runner_options(run)
    assert _keeps_stdin(options), options
    # Captured stdout is not a terminal, so no pseudo-terminal is asked for.
    assert "-t" not in options, options
    assert _inner(run) == ["ash", "mcp"], run


@pytest.mark.parametrize(
    ("words", "kept_open"),
    [
        pytest.param([], False, id="default-scan"),
        pytest.param(["scan"], False, id="scan"),
        # The deprecated top-level spelling of results report.
        pytest.param(["report"], False, id="report"),
        pytest.param(["results", "report"], False, id="results-report"),
        pytest.param(["results", "merge"], False, id="results-merge"),
        pytest.param(["results", "diff"], False, id="results-diff"),
        pytest.param(["results", "trend"], False, id="results-trend"),
        pytest.param(["results", "inspect"], True, id="results-inspect"),
        pytest.param(["mcp"], True, id="mcp"),
        # inspect is a group: findings is the Textual app, which reads keys, and
        # sarif-fields writes files. The same two commands sit under results.
        pytest.param(["inspect", "findings"], True, id="inspect-findings"),
        pytest.param(["inspect", "sarif-fields"], False, id="inspect-sarif-fields"),
        pytest.param(["inspect"], False, id="inspect-with-no-command"),
        pytest.param(
            ["results", "inspect", "findings"], True, id="results-inspect-findings"
        ),
        pytest.param(
            ["results", "inspect", "sarif-fields"],
            False,
            id="results-inspect-sarif-fields",
        ),
        pytest.param(
            ["results", "inspect"], False, id="results-inspect-with-no-command"
        ),
        # The rest of the results group reads nothing, so each keeps stdin to the caller.
        pytest.param(["results", "report"], False, id="results-report"),
        pytest.param(["results", "diff"], False, id="results-diff"),
        pytest.param(["results", "trend"], False, id="results-trend"),
        pytest.param(["results", "merge"], False, id="results-merge"),
        pytest.param(["results"], False, id="results-with-no-command"),
        # config asks before it changes a file in wizard, and in lint only under --fix
        # or --fix-unused and not when -y, --yes or --non-interactive spares the
        # question; nowhere else. A plain lint asks nothing, and it is the form a
        # `while read` loop over config files runs.
        pytest.param(["config", "lint"], False, id="config-lint"),
        pytest.param(["config", "lint", "--fix"], True, id="config-lint-fix"),
        pytest.param(
            ["config", "lint", "--fix-unused"], True, id="config-lint-fix-unused"
        ),
        pytest.param(
            ["config", "lint", "--fix", "--fix-unused"],
            True,
            id="config-lint-fix-and-fix-unused",
        ),
        pytest.param(["config", "lint", "--fix", "-y"], False, id="config-lint-fix-y"),
        pytest.param(
            ["config", "lint", "--fix", "--yes"], False, id="config-lint-fix-yes"
        ),
        pytest.param(
            ["config", "lint", "--fix", "--non-interactive"],
            False,
            id="config-lint-fix-non-interactive",
        ),
        pytest.param(
            ["config", "lint", "--fix-unused", "--non-interactive"],
            False,
            id="config-lint-fix-unused-non-interactive",
        ),
        # The order of the options does not matter, and -y may be one flag of a cluster.
        pytest.param(["config", "lint", "-y", "--fix"], False, id="config-lint-y-fix"),
        pytest.param(
            ["config", "lint", "--fix", "-vy"], False, id="config-lint-fix-vy-cluster"
        ),
        # The word after an option that takes a value is its value, whatever it spells,
        # as the CLI's parser reads it: --config names a file called --fix, so nothing
        # asks, and a config file called -y or --yes spares nothing when --fix is a real
        # flag. The value can follow --config, -o or a cluster that ends in a value
        # option (-vc), or be attached with `=`.
        pytest.param(
            ["config", "lint", "--config", "--fix"],
            False,
            id="config-lint-a-config-named-fix",
        ),
        pytest.param(
            ["config", "lint", "--config=--fix"],
            False,
            id="config-lint-a-config-named-fix-attached",
        ),
        pytest.param(
            ["config", "lint", "--fix", "--config", "-y"],
            True,
            id="config-lint-fix-a-config-named-y",
        ),
        pytest.param(
            ["config", "lint", "--fix", "--config=-y"],
            True,
            id="config-lint-fix-a-config-named-y-attached",
        ),
        pytest.param(
            ["config", "lint", "--fix", "-o", "--yes"],
            True,
            id="config-lint-fix-an-output-dir-named-yes",
        ),
        pytest.param(
            ["config", "lint", "--fix", "-vc", "-y"],
            True,
            id="config-lint-fix-vc-cluster-then-a-config-named-y",
        ),
        pytest.param(["config", "wizard"], True, id="config-wizard"),
        pytest.param(["config", "get"], False, id="config-get"),
        pytest.param(["config", "init"], False, id="config-init"),
        pytest.param(["config", "update"], False, id="config-update"),
        pytest.param(["config", "validate"], False, id="config-validate"),
        pytest.param(
            ["config", "validate-plugin-dependencies"],
            False,
            id="config-validate-plugin-dependencies",
        ),
        pytest.param(["config"], False, id="config-with-no-command"),
        pytest.param(["container", "build"], False, id="container-build"),
        # A later word that spells a reader is not the command: the words from the
        # subcommand on must spell the whole entry.
        pytest.param(
            ["config", "get", "wizard"], False, id="a-later-word-names-config-wizard"
        ),
        pytest.param(
            ["results", "report", "findings"],
            False,
            id="a-later-word-names-inspect-findings",
        ),
        # The value of a root option can name a command; it is not the subcommand.
        pytest.param(
            ["--phases", "mcp", "results", "report"], False, id="a-value-names-mcp"
        ),
        pytest.param(
            ["--phases", "report", "results", "inspect", "findings"],
            True,
            id="a-value-names-report-before-the-findings-view",
        ),
        pytest.param(
            ["scan", "fs", "--cli-json-input", "-"],
            True,
            id="scan-with-its-json-on-stdin",
        ),
        pytest.param(
            ["results", "report", "--cli-json-input", "-"],
            True,
            id="results-report-with-its-json-on-stdin",
        ),
        pytest.param(
            ["results", "report", "--cli-json-input=-"],
            True,
            id="report-with-its-json-attached",
        ),
        pytest.param(
            ["scan", "fs", "--cli-json-input", "params.json"],
            False,
            id="scan-with-its-json-in-a-file",
        ),
    ],
)
@pytest.mark.parametrize("stdin_kind", ["a-regular-file", "dev-null"])
def test_only_the_subcommands_that_read_stdin_keep_the_containers_stdin_open(
    runner, tmp_path, words, kept_open, stdin_kind
):
    """Stdin is a regular file (the shape of `./ash --source-dir "$d" < dirs.txt`
    inside a `while read` loop, or a job script fed to bash on stdin) or /dev/null.
    A scan given -i consumed that input, so the loop ended after one directory and
    the script lost the commands after ./ash. Only the commands that read stdin get
    -i: mcp, inspect findings, results inspect findings, config wizard, config lint
    when it is given --fix or --fix-unused and none of -y, --yes and
    --non-interactive (the only runs of it that ask a question), and any command
    given `--cli-json-input -`, which reads its parameters from it. The other commands
    of a group that holds a reader (results report, config get, inspect sarif-fields)
    read nothing and get none, and neither does a plain config lint. The list is
    checked against the CLI's own readers in
    test_ash_bash_entrypoint_subcommand_args.py, and the condition on config lint
    against its options in test_wrapper_contract_spec.py. The file's offset is read
    after the run: the wrapper itself must consume none of it, whichever way it
    decides."""
    source, out = _dirs(tmp_path)
    arguments = [
        "--no-build",
        "--source-dir",
        str(source),
        "--output-dir",
        str(out),
        *words,
    ]
    if stdin_kind == "a-regular-file":
        feed = tmp_path / "dirs.txt"
        feed.write_text("one\ntwo\n", encoding="utf-8")
        with feed.open("rb") as handle:
            result, calls = _run(runner, arguments, stdin=handle)
            # The child shares the file's offset; a read by the wrapper moves it.
            consumed = handle.tell()
        assert consumed == 0, "the wrapper read the caller's stdin"
    else:
        result, calls = _run(runner, arguments, stdin=subprocess.DEVNULL)
    shown = result.stdout + result.stderr
    assert result.returncode == 0, shown
    options = _runner_options(_only_run(calls, shown))
    assert _keeps_stdin(options) is kept_open, options


@pytest.mark.parametrize(
    ("words", "kept_open"),
    [
        pytest.param([], False, id="scan-in-the-background"),
        pytest.param(["inspect", "findings"], True, id="inspect-at-the-terminal"),
        pytest.param(
            ["results", "inspect", "findings"],
            True,
            id="results-inspect-at-the-terminal",
        ),
        pytest.param(["results", "report"], False, id="results-report-at-the-terminal"),
        # config lint asks at the terminal under --fix, and asks nothing without it.
        pytest.param(["config", "lint"], False, id="config-lint-at-the-terminal"),
        pytest.param(
            ["config", "lint", "--fix"], True, id="config-lint-fix-at-the-terminal"
        ),
    ],
)
def test_a_terminal_stdin_does_not_keep_the_containers_stdin_open(
    runner, tmp_path, words, kept_open
):
    """`./ash scan &` from an interactive shell: the terminal is on stdin AND stdout.
    With -i the runner reads the terminal and the background job stops on that read,
    so a scan gets no -i there, and neither does `./ash results report`. `./ash
    inspect findings` at the same terminal reads keys, so it keeps -i, as does the
    same view under `results`. The terminal is a real pseudo-terminal on both ends, which is the
    shape an earlier condition (-i whenever stdout was a terminal) gave -i to for a
    scan; a captured stdout would not tell the shapes apart. The runner's options
    come from the recording runner's log, not from the wrapper's output."""
    source, out = _dirs(tmp_path)
    try:
        controller, terminal = os.openpty()
    except OSError as error:  # pragma: no cover - a venue without pseudo-terminals
        pytest.skip(f"no pseudo-terminal on this host: {error}")
    printed: List[bytes] = []

    def drain() -> None:
        # Whatever the wrapper prints to its terminal is read here, so a write can
        # never block on a full pseudo-terminal buffer.
        while True:
            try:
                chunk = os.read(controller, 4096)
            except OSError:
                return
            if not chunk:
                return
            printed.append(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        result, calls = _run(
            runner,
            [
                "--no-build",
                "--source-dir",
                str(source),
                "--output-dir",
                str(out),
                *words,
            ],
            stdin=terminal,
            stdout=terminal,
        )
    finally:
        # The terminal end first: with it closed the drain's read ends (EIO on
        # Linux), the thread is joined, and only then is the controller closed, so
        # the thread never reads a closed, or reused, descriptor.
        os.close(terminal)
        reader.join(timeout=10)
        os.close(controller)
    shown = b"".join(printed).decode("utf-8", "replace") + result.stderr
    assert result.returncode == 0, shown
    run = _only_run(calls, shown)
    options = _runner_options(run)
    assert _keeps_stdin(options) is kept_open, options
