# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The reusable scan workflow runs ASH 3.9's spellings when its ASH has them.

Why this file exists
--------------------
ASH 3.9 scans a directory with ``ash scan fs PATH`` and renders saved results with
``ash results report``. Bare ``ash [options]``, ``--source-dir`` and the top-level
``ash report`` still work there, but each prints a deprecation line on stderr, and
they go in ASH v4.0. run-ash-security-scan.yml installs the ASH that ``ash-version``
names: the pull-request scan of this repository installs the head commit, the
required scan the base commit, and an outside caller may pin any tag, 3.8 and older
included. So the Run ASH and Show ASH Summary Report steps ask the installed ASH for
the new command's help, as the deploy targets do, and only an answer picks the older
spelling: a help that does not name the command, or the usage error that refuses the
word the command adds (``fs``, or ``results``). A probe that fails any other way (uvx
cannot fetch the source, ASH crashes) says nothing about the ASH's commands, so the
step fails with status 70, which ASH never gives, and the end of what the probe
printed, and runs neither spelling.

The scan step used to pass ``--source-dir .`` ahead of ``ash-args``, so a
``--source-dir`` in ``ash-args`` came later and named the directory scanned (click
keeps the last value). ``ash scan fs`` refuses a ``--source-dir`` beside a PATH that
names another directory, so the step takes the caller's ``--source-dir`` out of
``ash-args`` and names that directory the way the installed ASH does.

What is asserted
----------------
Each step's own script runs in bash as the runner runs it (``-e -o pipefail``), with
a stand-in uvx first on PATH. The stand-in answers the two help probes as a release
would and records every other call:

* ``3.9`` prints this tree's own help for ``ash scan fs --help`` and
  ``ash results report --help``, padded to thousands of lines;
* ``3.8`` prints the subject-less scan's help for ``ash scan fs --help``, as click
  shows a command's help before it refuses the extra word, and has no ``results``;
* ``refusing`` is an older ASH that refuses the word with click's usage error
  instead (exit 2), and has no ``results`` either;
* ``refusing-otherwise`` refuses with the other two phrases the steps read as a
  refusal: "No such command 'fs'" for the scan and "Got unexpected extra argument
  (results)" for the report, which ``refusing`` has the other way round;
* ``config-refused`` refuses the probe with click's usage error for a ``--config`` it
  cannot open (exit 2), after a usage line that names the command;
* ``no-name`` exits 0 with a help that names neither command;
* ``broken`` exits non-zero with only an error on stderr, as uvx does when it cannot
  install the source;
* ``names-it-and-fails`` prints the usage line, which names the command, and exits 1;
* ``numbered-failure`` prints 25 numbered lines and exits 1;
* ``hostile`` exits non-zero and prints lines that would be workflow commands.

It answers ``ash scan <subject> --help`` for ``workspace``, the one subject the step
asks about, and for ``image`` and ``git``, which it must not ask about, from files each
test writes, so a row says what the ASH it plays has. With nothing said it answers as
this tree does: the real help of the ``workspace`` subject, and the usage error this
tree gives for a subject it does not have. The rows that need another ASH give it: one
that also has ``image`` and ``git``, one that refuses a subject in each of the three
ways the step reads as a refusal, or one whose probe fails.

1. The scan runs ``ash scan fs .`` on 3.9 and ``ash --source-dir .`` on the releases
   that answer without the subject, with the same options after the directory on
   both, for each value the step's env selects a flag from, each option named word
   for word; its exit status is the step's on every command it runs. On ``broken``,
   ``names-it-and-fails``, ``numbered-failure`` and ``hostile`` the step fails with
   status 70 and the probe's last 20 lines, and runs no scan.
2. A ``--source-dir`` in ``ash-args``, written either way, is the directory on both;
   one that is another option's value is left as that value; one that names no
   directory (the last word, or nothing after its equals sign) is refused by the step,
   with or without use-betterleaks, by position and before any probe, since passed on
   it would take the next option the step adds as its directory, or name an empty
   path; a directory whose name starts with a dash is given as ``./`` plus the name,
   the same directory.
3. The 3.9 command line, run through this tree's CLI with the scan engine stubbed,
   scans that directory and prints no deprecation line. A deprecated spelling run the
   same way prints its line, so that check can fail.
4. The report runs ``ash results report`` on 3.9 and ``ash --output-dir ... report``
   on the releases that answer without ``results``, and its exit status is the step's.
   On ``broken``, ``names-it-and-fails``, ``numbered-failure`` and ``hostile`` the
   step fails with status 70 and runs no report.
5. The probes run with colour off, run without ``--reinstall``, do not print the help
   they read, and do not run at all for an ``ash-args`` the step refuses. Each names
   the config its step's command names, by its absolute path, in ``--config`` and in
   ASH_CONFIG: they start in RUNNER_TEMP, while the scan and the report start in the
   checkout, so a config written relative to the checkout would name a file that is
   not there. This tree's ``ash scan fs --help`` reads no config, which a row
   measures. No uvx call in the workflow file drops the runner's own uv settings:
   none passes ``--no-config`` or ``--config-file``, and none has UV_NO_CONFIG or
   UV_CONFIG_FILE set for it by an env map, an export, an assignment on its line or a
   write into GITHUB_ENV, and the file names neither variable anywhere, so nothing in
   it sets one by name. uv's tool commands, which uvx runs, ignore the scanned
   repository's uv settings whatever they pass, so the probes, the scan, the report
   and the tool installs all read the runner's own, such as a self-hosted runner's
   package index mirror, and the probes resolve ASH as the scan does.
6. Each step says on stderr which spelling it chose and why, and what a failed probe
   printed goes through ``one_line`` a line at a time, so no line of it is read as a
   workflow command.
7. An option of ash-args that names a workspace goes to the subject that scans it
   when, and only when, the installed ASH's own answer to ``ash scan workspace
   --help`` names the subject: ``--workspace FILE`` and ``--workspace-config`` to ``ash
   scan workspace FILE``. The subject's operand comes first, then the step's own
   options, then the rest of ash-args in the order it was written. The same options
   stay on ``ash scan fs`` as they were written, for it to refuse by name, when the ASH
   answers with the usage error that refuses the subject or with a help that does not
   name it, when ash-args names a clone, an image or an archive as well, and in the
   older spelling, which asks nothing more.
   An answer of any other kind, a usage error that refuses something else included,
   ends the step with status 70 and what the probe printed, as the first probe does.
   The probe is asked as the first one is: colour off, no ``--reinstall``, the scan's
   config named by its absolute path, from RUNNER_TEMP, and without ``--no-config``,
   which no uvx call in the job passes.
8. The routed command line is accepted by this tree's own CLI: the ``workspace`` forms
   are run through it with the scan engine stubbed, and a workspace left on ``fs`` is
   refused by name, never dropped.
9. A workspace that no scan can take is refused by the step by position, before any
   probe and whatever the ASH is: ``--workspace`` named twice, ``--workspace`` beside
   ``--source-dir``, and ``--workspace-config`` with no ``--workspace``. ASH refuses
   each on every spelling of the scan, so the refusal only spares the probe and the
   ``--reinstall`` that would come before it.
10. One clone, one image or one archive named in ash-args (``--source-git``,
    ``--image``, ``--image-archive``, ``--image-layout`` or ``--archive``) is scanned by
    ``ash scan fs`` with no directory and ash-args as written, whatever the ASH answers
    about a subject for it: the step asks nothing, and this tree's own CLI accepts the
    command line and hands the engine the clone or the image (the ash-args tests run
    the archive's through it). ``fs`` refuses them beside a directory, so with a
    ``--source-dir`` as well the directory stays and ASH refuses the pair by name. The
    step says on stderr which it did, naming an archive as such.
11. A second image or clone is refused by the step by position, before any probe and
    whatever the ASH is: ``--image`` named twice or with a comma in its value, and
    ``--source-git``, ``--image-archive``, ``--image-layout`` or ``--archive`` named
    twice. ASH scans two or more images as a batch and writes each image's reports to a
    directory of its own under the output directory, which the summary and artifact
    steps after the scan do not read, so the job fails after the scan even when every
    image is clean. Click keeps the last value of a repeated ``--source-git``,
    ``--image-archive``, ``--image-layout`` or ``--archive``, so the others would be
    dropped without a word. A comma in the value of another option names no image: the
    step routes it as usual.
12. With changed-files-only on, a workspace, a clone, an image or an archive named in
    ash-args is refused by the step by position, before any probe and whatever the ASH
    is. The workflow checks the base only against the checkout, and a workspace scan
    diffs each project in that project's own repository, so a project outside the
    checkout's repository would report every finding; a clone, an image or an archive
    is not the checkout at all.
13. An option that takes a value and has none is refused by the step by position,
    before any probe and with or without use-betterleaks: the last word of ash-args,
    an option the step routes included, and an option with nothing after its equals
    sign, which gives it an empty value (a workspace scan reads an empty ``--config=``
    as no config).

What it does not cover
----------------------
No real ASH 3.8 is installed: its answers are the stand-in's, in the shape the deploy
targets' tests use for the same probe (deploy/cdk-constructs/test/subject-probe.test.ts).

This tree has the ``workspace`` subject and no ``image`` or ``git`` subject, and no
ASH has them yet, so the step sends no image, clone or archive option to a subject.
The rows that hold this run against a stand-in ASH that answers it has both, whose help
is a usage line in this tree's style: it is asked nothing, and the rows read the command
line the step makes. A step that routes them again has to change those rows with it.
"""

from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest
import typer
import yaml
from typer.testing import CliRunner

from automated_security_helper.cli import scan_group
from automated_security_helper.cli.main import app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from tests.utils import github_actions as ga
from tests.utils.workflow_one_line import write_helper

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "run-ash-security-scan.yml"
RUN_ASH = "Run ASH"
REPORT = "Show ASH Summary Report"

posix_only = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None,
    reason="runs the step's bash script, which the workflow runs on Linux",
)

#: A stand-in for uvx. A call that ends in --help is a probe: it is logged to
#: $PROBE_LOG, with the directory it started in logged to $PROBE_CWD_LOG, and answered
#: as $UVX_RELEASE would answer `ash scan fs --help` and `ash results report --help`.
#: A leading --no-config is logged with the rest of the call and then set aside, so the
#: answers below read the same words whether or not a probe passes it. Every other call
#: is recorded to $CALLS_LOG, one argument per line with an END line after each call,
#: and the directory it started in to $CALL_CWD_LOG. A probe that reinstalled would not
#: start `--from ash-source ash`, so it gets the broken answer. A probe of `ash scan
#: <subject>` is answered from $SUBJECT_ANSWERS when that directory has the subject:
#: the file named for it holds what it prints and `<subject>.status` the status it
#: exits with, so each test says what the ASH it plays has. The ASH_CONFIG each call
#: has in its environment, or that it has none, is logged to $PROBE_ENV_LOG for a
#: probe and to $CALL_ENV_LOG for any other call.
STAND_IN_UVX = r"""#!/bin/sh
pad() {
  i=0
  while [ "$i" -lt 4000 ]; do
    echo "  --option-$i TEXT  A line of help."
    i=$((i + 1))
  done
}
config_env() {
  if [ -n "${ASH_CONFIG+set}" ]; then
    printf 'ASH_CONFIG=%s\n' "$ASH_CONFIG"
  else
    echo "ASH_CONFIG unset"
  fi
}
for last in "$@"; do :; done
if [ "${last:-}" = "--help" ]; then
  printf '%s NO_COLOR=%s\n' "$*" "${NO_COLOR:-}" >> "$PROBE_LOG"
  pwd >> "$PROBE_CWD_LOG"
  config_env >> "$PROBE_ENV_LOG"
  if [ "${1:-}" = "--no-config" ]; then shift; fi
  case "$UVX_RELEASE:$1 $2 $3 $4 $5" in
    "3.9:--from ash-source ash scan fs") cat "$FS_HELP"; pad; exit 0 ;;
    "3.9:--from ash-source ash results report") cat "$REPORT_HELP"; pad; exit 0 ;;
    "3.8:--from ash-source ash scan fs") echo " Usage: ash scan [OPTIONS]"; pad; exit 0 ;;
    "3.8:--from ash-source ash results report")
      echo "Error: No such command 'results'." >&2; exit 2 ;;
    "refusing:--from ash-source ash scan fs")
      printf '%s\n' "Usage: ash scan [OPTIONS]" "Error: Got unexpected extra argument (fs)" >&2
      exit 2 ;;
    "refusing:--from ash-source ash results report")
      echo "Error: No such command 'results'." >&2; exit 2 ;;
    "refusing-otherwise:--from ash-source ash scan fs")
      echo "Error: No such command 'fs'." >&2; exit 2 ;;
    "refusing-otherwise:--from ash-source ash results report")
      printf '%s\n' "Usage: ash [OPTIONS]" "Error: Got unexpected extra argument (results)" >&2
      exit 2 ;;
    "numbered-failure:--from ash-source ash scan fs"|"numbered-failure:--from ash-source ash results report")
      i=1
      while [ "$i" -le 25 ]; do
        printf 'probe line %02d\n' "$i" >&2
        i=$((i + 1))
      done
      exit 1 ;;
    "no-name:--from ash-source ash scan fs"|"no-name:--from ash-source ash results report")
      echo " Usage: ash [OPTIONS]"; pad; exit 0 ;;
    "names-it-and-fails:--from ash-source ash scan fs"|"names-it-and-fails:--from ash-source ash results report")
      echo " Usage: ash $4 $5 [OPTIONS]"
      echo "Error: it broke after printing its usage" >&2
      exit 1 ;;
    "hostile:--from ash-source ash scan fs"|"hostile:--from ash-source ash results report")
      printf '%s\n' "::warning::planted by the probe" "##[warning]planted too" >&2
      exit 1 ;;
    "config-refused:--from ash-source ash scan fs"|"config-refused:--from ash-source ash results report")
      printf '%s\n' "Usage: ash $4 $5 [OPTIONS]" "Try 'ash $4 $5 --help' for help." "" "Error: Invalid value for '--config': Path 'ops/ash.yaml' does not exist." >&2
      exit 2 ;;
  esac
  if [ "${4:-}" = "scan" ] && [ -f "$SUBJECT_ANSWERS/${5:-}.status" ]; then
    cat "$SUBJECT_ANSWERS/$5"
    exit "$(cat "$SUBJECT_ANSWERS/$5.status")"
  fi
  echo "error: Failed to fetch the source" >&2
  exit 1
fi
printf '%s\n' "$@" END >> "$CALLS_LOG"
pwd >> "$CALL_CWD_LOG"
config_env >> "$CALL_ENV_LOG"
exit "${UVX_EXIT:-0}"
"""

#: The values the Run ASH step's env gives it when every input is at its default,
#: except `verbose`: it is on by default and adds `--verbose` to each scan command
#: line, so the tests read those lines without it and the ones that need it give it.
SCAN_ENV = {
    "ASH_MODE": "local",
    "ASH_ARGS": "",
    "FAIL_ON_FINDINGS_PARAM": "--fail-on-findings",
    "VERBOSE": "",
    "CHANGED_FILES_ONLY": "",
    "BASE_REF": "",
}
#: Where SCAN_ENV is not the step's env with every input at its default.
SCAN_ENV_OFF_DEFAULT = {"VERBOSE": "--verbose"}
#: The variables of the step's env that SCAN_ENV leaves out. `_run` gives
#: ASH_OUTPUT_DIR. ASH_CONFIG and USE_BETTERLEAKS are empty when every input is at
#: its default, which test_scan_env_is_the_steps_env_with_every_input_at_its_default
#: checks; the tests that need them give them, and the script reads each through
#: ${VAR:-} or ${VAR:+}, and bare only where one of those found it non-empty, so
#: unset and empty are the same to it. ASH reads ASH_CFN_GUARD_RULES_DIR, and the
#: script never does.
NOT_IN_SCAN_ENV = frozenset(
    {"ASH_OUTPUT_DIR", "ASH_CONFIG", "USE_BETTERLEAKS", "ASH_CFN_GUARD_RULES_DIR"}
)

#: uvx's own words before the scan's.
UVX_SCAN = ["--reinstall", "--from", "ash-source", "ash"]
#: What the step passes after the directory, with SCAN_ENV.
OWN_OPTIONS = [
    "--output-dir",
    "out",
    "--no-progress",
    "--fail-on-findings",
    "--build-target",
    "ci",
    "--mode",
    "local",
]


#: The first probe the Run ASH step makes, which asks for `fs`, as the stand-in logs it.
FS_PROBE = "--from ash-source ash scan fs --help NO_COLOR=1"
#: The subjects of `ash scan` this tree has.
SCAN_SUBJECTS = frozenset(typer.main.get_command(app).commands["scan"].commands)
#: Thousands of lines to follow a help, so the step has to read the whole of one.
HELP_PADDING = "".join(f"  --option-{i} TEXT  A line of help.\n" for i in range(4000))


@functools.cache
def _workflow() -> dict:
    """The workflow file, parsed once for the module. Read only: the tests share it."""
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _steps() -> list[dict]:
    return _workflow()["jobs"]["ash"]["steps"]


def _script(name: str) -> str:
    matches = [step for step in _steps() if step.get("name") == name]
    assert len(matches) == 1, f"expected one {name!r} step, found {len(matches)}"
    return matches[0]["run"]


def _help(*command: str) -> str:
    """This tree's help for ``ash <command> --help``, as the probe reads it."""
    result = CliRunner().invoke(
        app,
        [*command, "--help"],
        prog_name="ash",
        env={"NO_COLOR": "1", "COLUMNS": "140"},
    )
    assert result.exit_code == 0, result.output
    return result.output


@functools.cache
def _this_trees_subject_answers() -> dict[str, tuple[int, str]]:
    """What this tree answers to ``ash scan <subject> --help``, for each subject
    ash-args can name: the status it exits with, and what it prints.

    A subject it has prints its help, which names it. One it does not have is refused
    with a usage error, which is what the step reads as a refusal.
    """
    answers = {}
    for subject in ("workspace", "image", "git"):
        result = CliRunner().invoke(
            app,
            ["scan", subject, "--help"],
            prog_name="ash",
            env={"NO_COLOR": "1", "COLUMNS": "140"},
        )
        answers[subject] = (result.exit_code, result.output)
    return answers


def _wave_2_subjects() -> dict[str, tuple[int, str]]:
    """An ASH that has the ``image`` and ``git`` subjects as well as ``workspace``.

    This tree has neither yet, so the two helps are a usage line and a sentence in the
    style of this tree's own, which is all the step reads: that the help names the
    subject.
    """
    return {
        "workspace": _this_trees_subject_answers()["workspace"],
        "image": (
            0,
            "\n Usage: ash scan image [OPTIONS] REF\n\n Scan a container image.\n",
        ),
        "git": (
            0,
            "\n Usage: ash scan git [OPTIONS] URL\n\n Scan a remote git repository.\n",
        ),
    }


#: The three ways an ASH that lacks a subject refuses `ash scan <subject> --help` so
#: that the step reads it as a refusal: this tree's own usage error, a group that reads
#: the word as an extra argument, and one that has no such command.
REFUSALS = ["not-a-subject", "extra-argument", "no-such-command"]


def _refusal(shape: str, subject: str) -> tuple[int, str]:
    if shape == "not-a-subject":
        return ASH_EXIT_USAGE_ERROR, (
            "Usage: ash scan [OPTIONS] COMMAND [ARGS]...\n"
            "Try 'ash scan --help' for help.\n\n"
            f"Error: '{subject}' is not a scan subject (subjects: fs). "
            f"To scan a directory, run 'ash scan fs {subject}'.\n"
        )
    if shape == "extra-argument":
        return 2, (
            "Usage: ash scan [OPTIONS]\n"
            f"Error: Got unexpected extra argument ({subject})\n"
        )
    return 2, f"Error: No such command '{subject}'.\n"


def _refusing(shape: str) -> dict[str, tuple[int, str]]:
    """An ASH that has `fs` and none of the subjects ash-args can name."""
    return {
        subject: _refusal(shape, subject) for subject in ("workspace", "image", "git")
    }


def _args(ash_args: str, **inputs: str) -> dict[str, str]:
    """The Run ASH step's env, with *ash_args* and any other inputs given on top."""
    return {**SCAN_ENV, "ASH_ARGS": ash_args, **inputs}


def _probe(subject: str, config: str = "") -> str:
    """The line the stand-in logs for ``ash scan <subject> --help``."""
    named = f" --config {config}" if config else ""
    return f"--from ash-source ash scan {subject}{named} --help NO_COLOR=1"


@pytest.fixture(scope="module")
def helps(tmp_path_factory) -> dict[str, Path]:
    directory = tmp_path_factory.mktemp("help")
    files = {}
    for key, command in (("fs", ("scan", "fs")), ("report", ("results", "report"))):
        files[key] = directory / f"{key}.txt"
        files[key].write_text(_help(*command), encoding="utf-8")
    return files


@dataclass(frozen=True)
class Ran:
    result: subprocess.CompletedProcess
    #: The calls the stand-in recorded, each its argument list.
    calls: list[list[str]]
    #: The probes it answered, each `<argv> NO_COLOR=<value>`.
    probes: list[str]
    #: The directory each probe started in, and each of the other calls.
    probe_dirs: list[str]
    call_dirs: list[str]
    #: The ASH_CONFIG in the environment of each probe, and of each of the other
    #: calls, or None where it was not set.
    probe_configs: list[str | None]
    call_configs: list[str | None]


def _configs(log: Path) -> list[str | None]:
    """The ASH_CONFIG the stand-in logged to *log*, one entry per call, None for a
    call whose environment had none."""
    lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return [
        line.removeprefix("ASH_CONFIG=") if line.startswith("ASH_CONFIG=") else None
        for line in lines
    ]


def _run(
    where: Path,
    helps: dict[str, Path],
    step: str,
    release: str,
    env: dict[str, str],
    subjects: dict[str, tuple[int, str]] | None = None,
) -> Ran:
    """Run the script of *step* in *where* with the stand-in uvx.

    *release* is how the stand-in answers the probes for ``fs`` and ``results``.
    *subjects* is what it answers to ``ash scan <subject> --help``, subject by subject,
    as the status it exits with and what it prints; left out, it answers as this tree
    does.
    """
    where.mkdir(parents=True, exist_ok=True)
    bin_dir = where / "bin"
    bin_dir.mkdir()
    uvx = bin_dir / "uvx"
    uvx.write_text(STAND_IN_UVX, encoding="utf-8")
    uvx.chmod(0o755)
    answers = where / "subject-answers"
    answers.mkdir()
    answered = _this_trees_subject_answers() if subjects is None else subjects
    for subject, (status, text) in answered.items():
        # A help is followed by thousands of lines, as a real one is long: the step
        # has to read the whole of it, not the first lines.
        padding = HELP_PADDING if status == 0 else ""
        (answers / subject).write_text(text + padding, encoding="utf-8")
        (answers / f"{subject}.status").write_text(str(status), encoding="utf-8")
    # The job's definer runs before either step does, into the same RUNNER_TEMP.
    runner_temp = where / "runner_temp"
    write_helper(_steps(), runner_temp)
    calls_log, probe_log = where / "calls", where / "probes"
    call_cwd_log, probe_cwd_log = where / "call-dirs", where / "probe-dirs"
    call_env_log, probe_env_log = where / "call-env", where / "probe-env"
    result = subprocess.run(
        [shutil.which("bash") or "bash", "-e", "-o", "pipefail", "-c", _script(step)],
        cwd=where,
        env={
            "PATH": os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]),
            "HOME": str(where),
            "RUNNER_TEMP": str(runner_temp),
            "ASH_UVX_SOURCE": "ash-source",
            "ASH_OUTPUT_DIR": "out",
            "UVX_RELEASE": release,
            "FS_HELP": str(helps["fs"]),
            "REPORT_HELP": str(helps["report"]),
            "CALLS_LOG": str(calls_log),
            "PROBE_LOG": str(probe_log),
            "CALL_CWD_LOG": str(call_cwd_log),
            "PROBE_CWD_LOG": str(probe_cwd_log),
            "CALL_ENV_LOG": str(call_env_log),
            "PROBE_ENV_LOG": str(probe_env_log),
            "SUBJECT_ANSWERS": str(answers),
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    calls: list[list[str]] = []
    current: list[str] = []
    lines = (
        calls_log.read_text(encoding="utf-8").splitlines() if calls_log.exists() else []
    )
    for line in lines:
        if line == "END":
            calls.append(current)
            current = []
        else:
            current.append(line)
    assert not current, f"a call with no END line: {current}"
    probes = (
        probe_log.read_text(encoding="utf-8").splitlines() if probe_log.exists() else []
    )
    probe_dirs = (
        probe_cwd_log.read_text(encoding="utf-8").splitlines()
        if probe_cwd_log.exists()
        else []
    )
    call_dirs = (
        call_cwd_log.read_text(encoding="utf-8").splitlines()
        if call_cwd_log.exists()
        else []
    )
    return Ran(
        result,
        calls,
        probes,
        probe_dirs,
        call_dirs,
        _configs(probe_env_log),
        _configs(call_env_log),
    )


def _output(ran: Ran) -> str:
    return ran.result.stdout + ran.result.stderr


@pytest.mark.unit
def test_this_trees_help_names_both_commands():
    """Control: the words the steps look for are in this tree's own help."""
    assert "scan fs" in _help("scan", "fs")
    assert "results report" in _help("results", "report")


@pytest.mark.unit
def test_scan_env_is_the_steps_env_with_every_input_at_its_default():
    """SCAN_ENV is written out by hand, so it is held to the step's own env map, read
    from the workflow with every input at its default, as a caller that passes no
    `with:` gets it. A renamed variable or a new one fails here, and so does a changed
    default that moves a value SCAN_ENV gives or makes ASH_CONFIG or USE_BETTERLEAKS
    non-empty, the two that SCAN_ENV leaves out as empty. ASH_OUTPUT_DIR and
    ASH_CFN_GUARD_RULES_DIR are held by name only: `_run` gives the first, and the
    script never reads the second."""
    workflow = ga.load_workflow(WORKFLOW)
    context = ga.base_context()
    context = ga.with_inputs(context, ga.call_inputs({}, workflow, context))
    (step,) = [s for s in workflow.jobs["ash"]["steps"] if s.get("name") == RUN_ASH]
    env = ga.render_env(step.get("env"), context)

    assert set(env) == set(SCAN_ENV) | NOT_IN_SCAN_ENV, sorted(env)
    expected = {**SCAN_ENV, **SCAN_ENV_OFF_DEFAULT}
    assert {name: env[name] for name in SCAN_ENV} == expected, env
    assert env["ASH_CONFIG"] == "", env
    assert env["USE_BETTERLEAKS"] == "", env
    assert "ASH_CFN_GUARD_RULES_DIR" not in step["run"]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "release, head",
    [
        ("3.9", ["scan", "fs", "."]),
        ("3.8", ["--source-dir", "."]),
        ("refusing", ["--source-dir", "."]),
        # The scan's other refusal: an unknown command, not an extra argument.
        ("refusing-otherwise", ["--source-dir", "."]),
        ("no-name", ["--source-dir", "."]),
    ],
)
def test_the_scan_names_the_directory_the_way_its_ash_does(
    tmp_path, helps, release, head
):
    ran = _run(tmp_path, helps, RUN_ASH, release, SCAN_ENV)

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [[*UVX_SCAN, *head, *OWN_OPTIONS]], _output(ran)
    # The help the probe read is not printed into the step's log.
    assert "Usage:" not in _output(ran)


#: The failed probes: uvx that cannot fetch the source, an ASH that prints the usage
#: line, which names the command, and then dies, and one that prints 25 lines and dies.
#: The exit status is not 0 in any, so none of the help is an answer: the status is read
#: before the words are.
FAILED_PROBES = [
    pytest.param("broken", "error: Failed to fetch the source", id="cannot-fetch"),
    pytest.param(
        "names-it-and-fails",
        "it broke after printing its usage",
        id="names-it-and-fails",
    ),
    pytest.param("numbered-failure", "probe line 25", id="twenty-five-lines"),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release, printed", FAILED_PROBES)
def test_the_scan_does_not_read_a_failed_probe_as_an_older_ash(
    tmp_path, helps, release, printed
):
    """A failed probe says nothing about the ASH's commands. Read as an older ASH, it
    would scan with the older spelling on an ASH that has the new one, with no word of
    why, and the older spelling is the one that goes in v4.0."""
    ran = _run(tmp_path, helps, RUN_ASH, release, SCAN_ENV)

    # 70, which ASH never gives: its 1 is "incomplete result", so a step that ended
    # with 1 could be a scan that reported that or a probe that failed.
    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    could_not_tell = "Could not tell whether the ASH this workflow installs has"
    assert f"{could_not_tell} 'ash scan fs'" in output
    assert "'ash scan fs --help' exited 1" in output
    # What the probe printed is the diagnosis.
    assert printed in output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, directory, path, rest",
    [
        ("--source-dir services/api", "services/api", "services/api", []),
        ("--source-dir=services/api", "services/api", "services/api", []),
        # The last one wins, as click resolves a repeated option.
        (
            "--verbose --source-dir a --source-dir=b --offline",
            "b",
            "b",
            ["--verbose", "--offline"],
        ),
        # The value of another option, which click reads as that value.
        ("--config --source-dir", ".", ".", ["--config", "--source-dir"]),
        # A name that starts with a dash: the same directory, never read as an option.
        ("--source-dir -x", "-x", "./-x", []),
        # A backslash is part of the word: ash-args is split on whitespace and never
        # read as shell text, so both spellings name the directory as it is written.
        ("--source-dir \\-x", "\\-x", "\\-x", []),
        ("--source-dir \\--verbose", "\\--verbose", "\\--verbose", []),
        # A quote is part of the word too, even one that is never closed; the CDK step,
        # whose command line is shell text, refuses that one instead.
        ('--source-dir "svc', '"svc', '"svc', []),
        ("--source-dir 'svc", "'svc", "'svc", []),
    ],
)
def test_a_source_dir_in_ash_args_names_the_directory(
    tmp_path, helps, ash_args, directory, path, rest
):
    env = {**SCAN_ENV, "ASH_ARGS": ash_args}

    (new,) = _run(tmp_path / "new", helps, RUN_ASH, "3.9", env).calls
    (old,) = _run(tmp_path / "old", helps, RUN_ASH, "3.8", env).calls

    assert new == [*UVX_SCAN, "scan", "fs", path, *OWN_OPTIONS, *rest]
    assert old == [*UVX_SCAN, "--source-dir", directory, *OWN_OPTIONS, *rest]


class _Engine:
    """Stands in for the engine behind ``ash scan fs`` and ``ash scan workspace``:
    records what it is handed."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, *args, **kwargs):
        self.calls.append(kwargs)


@pytest.fixture
def engine(monkeypatch) -> _Engine:
    stub = _Engine()
    monkeypatch.setattr(scan_group, "run_ash_scan_cli_command", stub)
    return stub


def _cli(argv: list[str]):
    """This tree's CLI run with *argv*, where the engine of ``fs`` and ``workspace`` is
    stubbed.

    Only an ``ash scan fs`` or ``ash scan workspace`` command line is run. Any other
    reaches the scan engine through the root command, which the ``engine`` fixture does
    not stub, and would scan for real; a step that has chosen another command fails the
    test here instead.
    """
    assert argv[:2] in (["scan", "fs"], ["scan", "workspace"]), (
        f"not a command line the stub covers: {argv}"
    )
    return CliRunner().invoke(app, argv, prog_name="ash")


def _prints_a_deprecation_line(result) -> bool:
    """Whether this tree's CLI printed a deprecation line of the kind ``scan fs`` and
    ``scan workspace`` print for a deprecated spelling before the engine runs: it
    starts `Deprecated:` and goes to stderr, which CliRunner keeps in `result.output`.
    The CLI's `DeprecationWarning:` lines, for a renamed command and for `--scanners`,
    do not contain `Deprecated`, and none prints here: `_cli` runs only those two
    commands, and the `engine` fixture stubs the engine, which prints the second."""
    return "Deprecated" in result.output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, directory",
    [
        ("", "."),
        ("--source-dir services/api", "services/api"),
        ("--source-dir=services/api", "services/api"),
        ("--source-dir -x", "./-x"),
        ("--phases scan -c config --exclude-scanners grype", "."),
    ],
)
def test_the_new_spelling_scans_that_directory_with_no_deprecation_line(
    tmp_path, helps, engine, monkeypatch, ash_args, directory
):
    (call,) = _run(
        tmp_path, helps, RUN_ASH, "3.9", {**SCAN_ENV, "ASH_ARGS": ash_args}
    ).calls
    monkeypatch.chdir(tmp_path)

    result = _cli(call[len(UVX_SCAN) :])

    assert result.exit_code == 0, result.output
    assert [kwargs["source_dir"] for kwargs in engine.calls] == [directory]
    assert engine.calls[0]["fail_on_findings"] is True
    assert not _prints_a_deprecation_line(result), result.output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("use_betterleaks", ["true", ""], ids=["betterleaks", "none"])
@pytest.mark.parametrize(
    "ash_args, position",
    [
        ("--source-dir", 1),
        ("--verbose --source-dir", 2),
        ("--source-dir=", 1),
        ("--verbose --source-dir=", 2),
    ],
)
def test_a_source_dir_with_no_directory_is_refused_before_anything_runs(
    tmp_path, helps, ash_args, position, use_betterleaks
):
    """Passed on, it would take the next option the step adds as its directory.

    With use-betterleaks on that is `--config-overrides`, and ASH would refuse the word
    after it, a config override, for the wrong reason. The step refuses it first, by
    position as it refuses `--` and a bare word, and asks the ASH nothing.

    Nothing after the equals sign names no directory either. The step takes the option
    out of ash-args and would scan the empty path, which ASH refuses only after the
    probe and a `--reinstall`.
    """
    env = {**SCAN_ENV, "ASH_ARGS": ash_args, "USE_BETTERLEAKS": use_betterleaks}

    ran = _run(tmp_path, helps, RUN_ASH, "3.9", env)

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(
        f"::error::ash-args word {position} is --source-dir with no directory after it"
    ), command


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("use_betterleaks", ["true", ""], ids=["betterleaks", "none"])
@pytest.mark.parametrize(
    "option",
    [
        "--workspace",
        "--workspace-config",
        "--image",
        "--image-archive",
        "--image-layout",
        "--source-git",
        "--git-ref",
        "--git-depth",
        "--archive",
    ],
)
def test_a_routed_option_with_no_value_after_it_is_refused_before_anything_runs(
    tmp_path, helps, option, use_betterleaks
):
    """An option the step routes, given as the last word of ash-args with no value.

    Passed on, routed or left on `fs`, it would take the next option the step adds as
    its value: with use-betterleaks on that is `--config-overrides`, which ASH would
    then read as the option's value. The step refuses the option by position, as it
    refuses `--source-dir` with no directory, and asks the ASH nothing.
    """
    env = {**SCAN_ENV, "ASH_ARGS": option, "USE_BETTERLEAKS": use_betterleaks}

    ran = _run(tmp_path, helps, RUN_ASH, "3.9", env)

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(
        "::error::ash-args word 1 is an option that takes a value,"
        " with no word after it"
    ), command


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "release, words",
    [
        ("3.9", ["results", "report", "--output-dir", "out"]),
        ("3.8", ["--output-dir", "out", "report"]),
        ("refusing", ["--output-dir", "out", "report"]),
        # The report's other refusal: an extra argument, not an unknown command.
        ("refusing-otherwise", ["--output-dir", "out", "report"]),
        ("no-name", ["--output-dir", "out", "report"]),
    ],
)
@pytest.mark.parametrize(
    "config, config_words",
    [("", []), ("ops/ash.yaml", ["--config", "ops/ash.yaml"])],
    ids=["no-config", "config"],
)
def test_the_report_uses_the_results_group_when_its_ash_has_it(
    tmp_path, helps, release, words, config, config_words
):
    ran = _run(tmp_path, helps, REPORT, release, {"ASH_CONFIG": config})

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [["--from", "ash-source", "ash", *words, *config_words]]
    assert "Usage:" not in _output(ran)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release, printed", FAILED_PROBES)
def test_the_report_does_not_read_a_failed_probe_as_an_older_ash(
    tmp_path, helps, release, printed
):
    ran = _run(tmp_path, helps, REPORT, release, {"ASH_CONFIG": ""})

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    could_not_tell = "Could not tell whether the ASH this workflow installs has"
    assert f"{could_not_tell} 'ash results report'" in output
    assert "'ash results report --help' exited 1" in output
    assert printed in output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "step, env, asked",
    [
        (RUN_ASH, SCAN_ENV, "ash scan fs"),
        (REPORT, {"ASH_CONFIG": ""}, "ash results report"),
    ],
    ids=["scan", "report"],
)
def test_a_probe_refused_with_another_usage_error_stops_the_step(
    tmp_path, helps, step, env, asked
):
    """The refusal of the word the new spelling adds is a usage error, and click's
    usage errors exit 2. A usage error that refuses something else first, here a
    `--config` path the probe does not name, says nothing about the ASH's commands,
    though its usage line names the command: the step stops with status 70 and runs
    neither spelling."""
    ran = _run(tmp_path, helps, step, "config-refused", env)

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    could_not_tell = "Could not tell whether the ASH this workflow installs has"
    assert f"{could_not_tell} '{asked}'" in output
    assert f"'{asked} --help' exited 2" in output
    assert "Invalid value for '--config'" in output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "step, env, asked",
    [
        (RUN_ASH, SCAN_ENV, "ash scan fs"),
        (REPORT, {"ASH_CONFIG": ""}, "ash results report"),
    ],
    ids=["scan", "report"],
)
def test_a_failed_probe_shows_its_last_twenty_lines_and_no_others(
    tmp_path, helps, step, env, asked
):
    """The probe printed 25 lines and failed: the step shows lines 6 to 25.

    Fewer would cut the line that says why, and more would put a whole traceback in a
    log the reader scrolls through for the one line that matters.
    """
    ran = _run(tmp_path, helps, step, "numbered-failure", env)

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    could_not_tell = "Could not tell whether the ASH this workflow installs has"
    assert f"{could_not_tell} '{asked}'" in output
    for number in range(6, 26):
        assert f"probe line {number:02d}" in output, (number, output)
    for number in range(1, 6):
        assert f"probe line {number:02d}" not in output, (number, output)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "step, env",
    [(RUN_ASH, SCAN_ENV), (REPORT, {"ASH_CONFIG": ""})],
    ids=["scan", "report"],
)
def test_what_a_failed_probe_printed_is_not_read_as_a_workflow_command(
    tmp_path, helps, step, env
):
    """The tail of a failed probe is shown a line at a time through one_line: a line the
    probe printed that starts with `::`, or holds `##[`, would otherwise be the
    runner's to act on, and it comes from the installed ASH, which loads the scanned
    repository's config before it reads --help."""
    ran = _run(tmp_path, helps, step, "hostile", env)

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    # Shown, not dropped.
    assert "planted by the probe" in output and "planted too" in output
    # The one workflow command is the step's own error.
    (own,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert own.startswith("::error::Could not tell whether the ASH"), own


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release", ["3.9", "3.8"])
def test_the_reports_exit_status_is_the_steps(tmp_path, helps, release):
    ran = _run(tmp_path, helps, REPORT, release, {"ASH_CONFIG": "", "UVX_EXIT": "1"})
    assert ran.result.returncode == 1, _output(ran)
    assert len(ran.calls) == 1


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("named", [False, True], ids=["no-config", "config"])
def test_the_probes_run_with_colour_off_and_never_reinstall(tmp_path, helps, named):
    # Each names the config its step's command does, so no ASH this job runs is
    # left to find the checkout's config, though --help reads none, and each reads
    # the runner's own uv settings, as the scan does: no probe passes --no-config.
    # The path is absolute, which a probe takes as it is; the rows that give a
    # relative one follow the workspace rows below.
    config = str(tmp_path / "ops" / "ash.yaml") if named else ""
    config_words = f" --config {config}" if config else ""
    env = {"ASH_CONFIG": config}
    scan = _run(tmp_path / "scan", helps, RUN_ASH, "3.9", {**SCAN_ENV, **env})
    report = _run(tmp_path / "report", helps, REPORT, "3.9", env)

    assert scan.probes == [
        f"--from ash-source ash scan fs{config_words} --help NO_COLOR=1"
    ]
    assert report.probes == [
        f"--from ash-source ash results report{config_words} --help NO_COLOR=1"
    ]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release", ["3.9", "3.8"])
@pytest.mark.parametrize(
    "step, env",
    [(RUN_ASH, SCAN_ENV), (REPORT, {"ASH_CONFIG": ""})],
    ids=["scan", "report"],
)
def test_the_help_is_asked_from_runner_temp_and_the_scan_runs_in_the_checkout(
    tmp_path, helps, step, env, release
):
    """Each step asks its question from RUNNER_TEMP: an older ASH can read its own
    config before it answers `--help`, so the probe must not start where the
    checkout's file is. The `cd` stays inside the probe: the scan and the report start
    in the checkout, where they have to run. uvx reads none of the checkout's uv
    settings wherever it starts, so no probe passes --no-config, as no uvx call in the
    job does."""
    ran = _run(tmp_path, helps, step, release, env)

    assert ran.result.returncode == 0, _output(ran)
    assert ran.probe_dirs == [str(tmp_path / "runner_temp")], ran.probe_dirs
    assert [probe.split().count("--no-config") for probe in ran.probes] == [0], (
        ran.probes
    )
    assert ran.call_dirs == [str(tmp_path)], ran.call_dirs


#: A word that runs uv's tool runner: `uvx`, or `uv tool run`, the same command. Not a
#: name that ends in it (`ash-install-preflight-uvx.ran`) or starts with it (`uvx_ran`).
_TOOL_RUNNER = re.compile(r"(?<![\w./-])(?:uvx|uv\s+tool\s+run)(?=\s)")
#: The calls of it in the workflow file: the three help probes, the three installs
#: that run the scan, the report's two, the check that the installed ASH can install
#: tools, and the four installs of scanner tools.
TOOL_RUNS = 13
#: What drops the runner's own uv settings for a call: uv's options, and the
#: variables uv reads as those options.
_SETTINGS_OPTIONS = ("--no-config", "--config-file")
_SETTINGS_VARIABLES = ("UV_NO_CONFIG", "UV_CONFIG_FILE")
#: One of the variables given a value on a call's line before the call, bare or after
#: `env`: `UV_NO_CONFIG=1 uvx ...` or `env UV_CONFIG_FILE=uv.toml uvx ...`.
_SETTINGS_ASSIGNED = re.compile(r"(?<![\w$])(UV_NO_CONFIG|UV_CONFIG_FILE)=")
#: One of them exported by a line of a script, with a value or without one.
_SETTINGS_EXPORTED = re.compile(
    r"(?<![\w-])export\s+(?:[^#;&|]*\s)?(UV_NO_CONFIG|UV_CONFIG_FILE)(?!\w)"
)
#: A line that writes into GITHUB_ENV, which sets a variable for the steps after it:
#: a redirection or a tee whose target is GITHUB_ENV.
_WRITES_GITHUB_ENV = re.compile(r"(?:>>?|\btee\b[^;&|]*?)\s*[\"']?\$\{?GITHUB_ENV\b")


def _simple_commands(line: str) -> list[str]:
    """*line* cut into the simple commands bash reads in it: at each `;`, `&&`, `||`,
    `|` or `|&` that stands outside quotes, backticks and `$(...)`, and up to a `#`
    that starts a word there, which begins a comment. Outside single quotes a
    backslash escapes the next character, and inside double quotes `$(` or a backtick
    opens a command whose own quotes nest."""
    commands = []
    start = 0
    # What closes each context opened so far, innermost last: a quote, `)` for `$(`
    # or for a parenthesis inside one, and a backtick.
    closers: list[str] = []
    at = 0
    while at < len(line):
        char = line[at]
        inner = closers[-1] if closers else ""
        if inner == "'":
            if char == "'":
                closers.pop()
            at += 1
            continue
        if char == "\\":
            at += 2
            continue
        if inner == '"':
            if char == '"':
                closers.pop()
            elif line.startswith("$(", at):
                closers.append(")")
                at += 1
            elif char == "`":
                closers.append("`")
            at += 1
            continue
        if char in "'\"":
            closers.append(char)
        elif line.startswith("$(", at):
            closers.append(")")
            at += 1
        elif char == "`":
            if inner == "`":
                closers.pop()
            else:
                closers.append("`")
        elif inner == ")" and char == "(":
            closers.append(")")
        elif inner == ")" and char == ")":
            closers.pop()
        elif not closers:
            if char == "#" and (at == 0 or line[at - 1].isspace()):
                break
            if line.startswith(("&&", "||", "|&"), at):
                commands.append(line[start:at])
                at += 2
                start = at
                continue
            if char in ";|":
                commands.append(line[start:at])
                start = at + 1
        at += 1
    commands.append(line[start:at])
    return [command.strip() for command in commands if command.strip()]


def _dropped_uv_settings(workflow: dict) -> list[tuple[str, list[str]]]:
    """Each call of uv's tool runner in *workflow*'s run scripts: the step that makes
    it, and what drops the runner's own uv settings for it, nothing for a call that
    keeps them.

    A call drops them when it passes --no-config or --config-file among uv's own
    words, those before `ash`, the command it runs, or when UV_NO_CONFIG or
    UV_CONFIG_FILE is set for it: in the env map of the workflow, the job, the job's
    container or the step, by an export in the step's script, by a write into
    GITHUB_ENV, or on the call's line before it, bare or after `env`. The scripts are
    read as bash reads them for this: a line that ends in a backslash goes on on the
    next one; a line is read command by command, at a `;`, `&&`, `||` or `|` outside
    quotes and command substitutions; a comment makes no call, and a command that is a
    message (echo or printf) makes none and exports nothing; and a step whose script
    writes into GITHUB_ENV and gives either variable a value there, by echo, printf or a
    heredoc, is read as setting it for every call of the job, those of the steps
    after it included.
    """
    found = []
    for job in workflow["jobs"].values():
        steps = job.get("steps") or []
        scripts = [
            str(step.get("run") or "").replace("\\\n", " ").splitlines()
            for step in steps
        ]
        # Set for every call of the job, those of the steps after it included: by a
        # step whose script writes into GITHUB_ENV and gives either variable a value.
        for_the_job: list[str] = []
        for lines in scripts:
            # A blank line or a comment has no commands, and writes nothing.
            written = [line for line in lines if _simple_commands(line)]
            if not any(_WRITES_GITHUB_ENV.search(line) for line in written):
                continue
            for line in written:
                for assigned in _SETTINGS_ASSIGNED.finditer(line):
                    entry = f"GITHUB_ENV {assigned.group(1)}"
                    if entry not in for_the_job:
                        for_the_job.append(entry)
        # A job's container is its image's name, or a mapping that may hold an env
        # map, which every step of the job runs with.
        container = job.get("container")
        container_env = container.get("env") if isinstance(container, dict) else None
        for step, lines in zip(steps, scripts):
            # Set for every call the step makes: by an env map, or by an export.
            for_the_step = [
                f"{level} env {variable}"
                for level, env in (
                    ("workflow", workflow.get("env")),
                    ("job", job.get("env")),
                    ("container", container_env),
                    ("step", step.get("env")),
                )
                for variable in _SETTINGS_VARIABLES
                if variable in (env or {})
            ]
            calls = []
            commands = [
                command
                for line in lines
                for command in _simple_commands(line)
                if command.split()[0] not in ("echo", "printf")
            ]
            for command in commands:
                for exported in _SETTINGS_EXPORTED.finditer(command):
                    for_the_step.append(f"export {exported.group(1)}")
                for call in _TOOL_RUNNER.finditer(command):
                    own = re.match(r"\s+(.*?)\s+ash(?=\s|$)", command[call.end() :])
                    assert own, f"{step.get('name')!r} runs uvx without ash: {command}"
                    options = {word.split("=", 1)[0] for word in own.group(1).split()}
                    dropped = sorted(options.intersection(_SETTINGS_OPTIONS))
                    for assigned in _SETTINGS_ASSIGNED.finditer(
                        command[: call.start()]
                    ):
                        dropped.append(f"{assigned.group(1)}= before the call")
                    calls.append(dropped)
            name = str(step.get("name"))
            found += [(name, dropped + for_the_step + for_the_job) for dropped in calls]
    return found


def _uv_settings_variables_named(workflow: dict) -> list[str]:
    """Each of UV_NO_CONFIG and UV_CONFIG_FILE that *workflow* names anywhere: in a
    key or a value at any depth, so in a run script, an env map or an action's input
    alike. A run script's comments are part of its text; the parsed file holds no
    YAML comment."""
    text = json.dumps(workflow, default=str)
    return [name for name in _SETTINGS_VARIABLES if name in text]


@pytest.mark.unit
def test_no_uvx_call_in_the_workflow_drops_the_runners_uv_settings():
    """No uvx call in the workflow file passes --no-config or --config-file, and none
    has UV_NO_CONFIG or UV_CONFIG_FILE set for it.

    uvx is `uv tool run` (https://docs.astral.sh/uv/concepts/tools/), and of tool
    commands uv says: "For `tool` commands, which operate at the user level, local
    configuration files will be ignored"
    (https://docs.astral.sh/uv/concepts/configuration-files/). So no uvx call reads
    the scanned repository's uv settings, whatever it passes. What --no-config and
    UV_NO_CONFIG drop on a uvx call is the runner's own user- and system-level files,
    and --config-file and UV_CONFIG_FILE read one named file in their place. A
    self-hosted runner's package index mirror in /etc/uv/uv.toml is one of those
    files, and the install that runs the scan reads it. With none of the four on any
    call, every uvx call in the job resolves ASH through that mirror as well, so the
    probes, which ask the installed ASH what it has, answer for the ASH the scan
    installs. The calls differ on --reinstall by design: the probes never pass it,
    which test_the_probes_run_with_colour_off_and_never_reinstall holds.

    The calls are found by reading the run scripts and counted, so a reading that
    finds none, or misses one, fails here. The workflow sets neither variable, so
    test_the_check_flags_each_way_to_drop_the_runners_uv_settings feeds the check
    each way to set them. It names neither anywhere either: that holds the ways to set
    one by name that the reading does not follow, such as `declare -x`, `set -a` or an
    action's input, and test_the_file_wide_check_finds_either_variable_named_anywhere
    feeds that check.
    """
    found = _dropped_uv_settings(_workflow())

    assert len(found) == TOOL_RUNS, found
    assert [(step, dropped) for step, dropped in found if dropped] == []
    assert _uv_settings_variables_named(_workflow()) == []


#: A call of uvx as the scan step makes one, which keeps the runner's uv settings.
_A_CALL = 'uvx --from "${ASH_UVX_SOURCE}" ash scan fs .'


def _one_call(
    line: str = _A_CALL,
    script: str = "",
    workflow_env: dict[str, str] | None = None,
    job_env: dict[str, str] | None = None,
    step_env: dict[str, str] | None = None,
    container: dict | str | None = None,
) -> dict:
    """A workflow of one job with one step, whose script is *script* and then *line*,
    with the env maps given for the workflow, the job and the step, and the job's
    *container* as a workflow file gives it: an image name, or a mapping that may hold
    an env map."""
    step = {"name": "Run ASH", "env": step_env or {}, "run": f"{script}{line}\n"}
    job = {"env": job_env or {}, "steps": [step]}
    if container is not None:
        job["container"] = container
    return {"env": workflow_env or {}, "jobs": {"ash": job}}


@pytest.mark.unit
@pytest.mark.parametrize(
    "workflow, dropped",
    [
        pytest.param(
            _one_call(
                'fs_help="$(cd "${RUNNER_TEMP}" && NO_COLOR=1'
                ' ${probe_config:+env ASH_CONFIG="${probe_config}"}'
                ' uvx --from "${ASH_UVX_SOURCE}" ash scan fs'
                ' ${probe_config:+--config "${probe_config}"} --help 2>&1)"'
                " || fs_help_status=$?",
                script="export LC_ALL=C\n",
            ),
            [],
            id="the-probes-env-before-the-call",
        ),
        pytest.param(
            _one_call('uvx --no-config --from "${ASH_UVX_SOURCE}" ash scan fs .'),
            ["--no-config"],
            id="no-config",
        ),
        pytest.param(
            _one_call(
                'uvx --config-file="${RUNNER_TEMP}/uv.toml"'
                ' --from "${ASH_UVX_SOURCE}" ash scan fs .'
            ),
            ["--config-file"],
            id="config-file",
        ),
        pytest.param(
            _one_call(workflow_env={"UV_NO_CONFIG": "1"}),
            ["workflow env UV_NO_CONFIG"],
            id="workflow-env",
        ),
        pytest.param(
            _one_call(job_env={"UV_CONFIG_FILE": "/etc/ash/uv.toml"}),
            ["job env UV_CONFIG_FILE"],
            id="job-env",
        ),
        pytest.param(
            _one_call(step_env={"UV_NO_CONFIG": "true"}),
            ["step env UV_NO_CONFIG"],
            id="step-env",
        ),
        pytest.param(
            _one_call(script='export UV_CONFIG_FILE="${RUNNER_TEMP}/uv.toml"\n'),
            ["export UV_CONFIG_FILE"],
            id="export",
        ),
        pytest.param(
            _one_call(f"UV_NO_CONFIG=1 {_A_CALL}"),
            ["UV_NO_CONFIG= before the call"],
            id="assignment",
        ),
        pytest.param(
            _one_call(f"env UV_CONFIG_FILE=/etc/ash/uv.toml {_A_CALL}"),
            ["UV_CONFIG_FILE= before the call"],
            id="env",
        ),
        pytest.param(
            _one_call(script='echo "UV_NO_CONFIG=1" >> "$GITHUB_ENV"\n'),
            ["GITHUB_ENV UV_NO_CONFIG"],
            id="github-env-by-echo",
        ),
        pytest.param(
            _one_call(
                script=(
                    "cat >> \"${GITHUB_ENV}\" <<'EOF'\n"
                    "UV_CONFIG_FILE=/etc/ash/uv.toml\n"
                    "EOF\n"
                )
            ),
            ["GITHUB_ENV UV_CONFIG_FILE"],
            id="github-env-by-heredoc",
        ),
        pytest.param(
            _one_call(
                'echo probing && uvx --no-config --from "${ASH_UVX_SOURCE}"'
                " ash scan fs ."
            ),
            ["--no-config"],
            id="a-call-after-an-echo",
        ),
        pytest.param(
            _one_call(script='echo "uvx exited $(one_line "${status}"); uvx said:"\n'),
            [],
            id="a-message-that-names-uvx",
        ),
        pytest.param(
            _one_call(
                script=(
                    "printf 'UV_CONFIG_FILE=%s\\n' /etc/ash/uv.toml"
                    ' >> "$GITHUB_ENV"\n'
                )
            ),
            ["GITHUB_ENV UV_CONFIG_FILE"],
            id="github-env-by-printf",
        ),
        pytest.param(
            _one_call(
                container={"image": "ubuntu:24.04", "env": {"UV_NO_CONFIG": "1"}}
            ),
            ["container env UV_NO_CONFIG"],
            id="container-env",
        ),
        pytest.param(
            _one_call(container="ubuntu:24.04"),
            [],
            id="a-container-named-by-its-image-alone",
        ),
    ],
)
def test_the_check_flags_each_way_to_drop_the_runners_uv_settings(workflow, dropped):
    """The check of the test above, fed one call for each way to drop the runner's uv
    settings, and one that keeps them as the probes are written: NO_COLOR and, by
    `env`, ASH_CONFIG put in its environment, in a script that exports another
    variable. A write into GITHUB_ENV, by echo and by a heredoc, drops them for every
    call of the job. A write by printf does too, and so does the env map of the job's
    container, which the job's steps run in; a container named by its image alone sets
    neither variable. A call after a message on the same line is still a call, and a
    message whose quoted text names uvx after a semicolon is not one. The
    workflow sets neither UV_NO_CONFIG nor UV_CONFIG_FILE, so these
    rows show that the check reads them."""
    assert _dropped_uv_settings(workflow) == [("Run ASH", dropped)]


#: A step that sets UV_NO_CONFIG for the steps after it, with no run script:
#: github-script's `core.exportVariable` writes the variable into GITHUB_ENV.
_EXPORTED_BY_AN_ACTION = {
    "uses": "actions/github-script",
    "with": {"script": "core.exportVariable('UV_NO_CONFIG', '1')"},
}


@pytest.mark.unit
@pytest.mark.parametrize(
    "workflow, named",
    [
        pytest.param(
            _one_call(script="declare -x UV_NO_CONFIG=1\n"),
            ["UV_NO_CONFIG"],
            id="declare-x",
        ),
        pytest.param(
            _one_call(script="set -a\nUV_CONFIG_FILE=/etc/ash/uv.toml\n"),
            ["UV_CONFIG_FILE"],
            id="set-a",
        ),
        pytest.param(
            {"jobs": {"ash": {"steps": [_EXPORTED_BY_AN_ACTION]}}},
            ["UV_NO_CONFIG"],
            id="an-actions-input",
        ),
        pytest.param(
            _one_call(
                container={"image": "ubuntu:24.04", "options": "-e UV_NO_CONFIG=1"}
            ),
            ["UV_NO_CONFIG"],
            id="container-options",
        ),
        pytest.param(_one_call(), [], id="a-call-that-keeps-them"),
    ],
)
def test_the_file_wide_check_finds_either_variable_named_anywhere(workflow, named):
    """The check that the workflow names neither UV_NO_CONFIG nor UV_CONFIG_FILE, fed
    a way to set one that the reading of the run scripts does not follow: an export
    by `declare -x`, an assignment after `set -a`, an action's input, which is in no
    run script, and the docker options of the job's container. A call that keeps the
    runner's uv settings names neither."""
    assert _uv_settings_variables_named(workflow) == named


@pytest.mark.integration
@posix_only
def test_an_ash_args_the_step_refuses_starts_no_probe(tmp_path, helps):
    ran = _run(
        tmp_path, helps, RUN_ASH, "3.9", {**SCAN_ENV, "ASH_ARGS": "--verbose scan"}
    )

    assert ran.result.returncode != 0, _output(ran)
    assert ran.probes == [] and ran.calls == []


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "step, env, release, said",
    [
        (
            RUN_ASH,
            SCAN_ENV,
            "3.9",
            "scanning with 'ash scan fs': its help names 'scan fs'",
        ),
        (
            RUN_ASH,
            SCAN_ENV,
            "3.8",
            (
                "scanning with the older spelling: the help of 'ash scan fs --help' "
                "does not name 'scan fs'"
            ),
        ),
        (
            RUN_ASH,
            SCAN_ENV,
            "refusing",
            "scanning with the older spelling: this ASH refused the word 'fs'",
        ),
        (
            REPORT,
            {"ASH_CONFIG": ""},
            "3.9",
            "reporting with 'ash results report': its help names 'results report'",
        ),
        (
            REPORT,
            {"ASH_CONFIG": ""},
            "no-name",
            (
                "reporting with the older spelling: the help of "
                "'ash results report --help' does not name 'results report'"
            ),
        ),
        (
            REPORT,
            {"ASH_CONFIG": ""},
            "3.8",
            "reporting with the older spelling: this ASH refused the word 'results'",
        ),
        (
            RUN_ASH,
            SCAN_ENV,
            "refusing-otherwise",
            "scanning with the older spelling: this ASH refused the word 'fs'",
        ),
        (
            REPORT,
            {"ASH_CONFIG": ""},
            "refusing-otherwise",
            "reporting with the older spelling: this ASH refused the word 'results'",
        ),
    ],
    ids=[
        "scan-3.9",
        "scan-3.8",
        "scan-refusing",
        "report-3.9",
        "report-no-name",
        "report-3.8",
        "scan-refusing-otherwise",
        "report-refusing-otherwise",
    ],
)
def test_the_steps_say_which_spelling_they_chose_and_why(
    tmp_path, helps, step, env, release, said
):
    ran = _run(tmp_path, helps, step, release, env)

    assert f"ash: {said}" in ran.result.stderr, _output(ran)


WORKSPACE_FILE = "services.code-workspace"
CLONE_URL = "https://example.invalid/repo.git"
#: What use-betterleaks adds, after the rest of ash-args.
BETTERLEAKS_OPTIONS = [
    "--config-overrides",
    "ash_plugin_modules+=[automated_security_helper.plugin_modules.ash_betterleaks_plugins]",
    "--config-overrides",
    "scanners.betterleaks.enabled=true",
    "--config-overrides",
    "scanners.gitleaks.enabled=false",
]


def _routed(subject: str) -> str:
    """What the step says when it scans with the subject its ash-args name."""
    return f"ash: scanning with 'ash scan {subject}': its help names 'scan {subject}'"


def _kept(subject: str) -> str:
    """What the step says when its ASH has no such subject: it scans with `fs`."""
    return (
        "ash: scanning with 'ash scan fs' and ash-args as written: "
        f"this ASH has no 'ash scan {subject}'"
    )


@pytest.mark.unit
@pytest.mark.parametrize("subject", ["workspace", "image", "git"])
def test_this_trees_answer_for_a_subject_is_one_the_step_reads(subject):
    """Control for the rows that play this tree. A subject it has prints a help that
    names it, which the step reads as the subject being there; one it lacks is refused
    with a usage error, which the step reads as a refusal. Which of the two holds is
    this tree's: once it has the image and git subjects, those read the first way."""
    status, text = _this_trees_subject_answers()[subject]

    if subject in SCAN_SUBJECTS:
        assert status == 0, text
        assert f"scan {subject}" in text, text
    else:
        assert status != 0, text
        assert "is not a scan subject" in text, text


#: The forms in which ash-args names a workspace, with the operands the workspace
#: subject is given right after its name and the words it is given after the step's own
#: options, which keep the order ash-args had them in.
WORKSPACE_FORMS = [
    pytest.param(
        f"--workspace {WORKSPACE_FILE}",
        [WORKSPACE_FILE],
        [],
        id="workspace",
    ),
    pytest.param(
        f"--workspace={WORKSPACE_FILE}",
        [WORKSPACE_FILE],
        [],
        id="workspace-equals",
    ),
    pytest.param(
        f"--workspace {WORKSPACE_FILE} --workspace-config policy.yaml",
        [WORKSPACE_FILE],
        ["--workspace-config", "policy.yaml"],
        id="with-policy",
    ),
    pytest.param(
        f"--workspace-config policy.yaml --workspace {WORKSPACE_FILE}",
        [WORKSPACE_FILE],
        ["--workspace-config", "policy.yaml"],
        id="policy-first",
    ),
    pytest.param(
        f"--workspace-config=policy.yaml --workspace={WORKSPACE_FILE}",
        [WORKSPACE_FILE],
        ["--workspace-config", "policy.yaml"],
        id="both-with-equals",
    ),
    pytest.param(
        f"--verbose --workspace {WORKSPACE_FILE} --exclude-scanners grype -c config",
        [WORKSPACE_FILE],
        ["--verbose", "--exclude-scanners", "grype", "-c", "config"],
        id="among-other-options",
    ),
    pytest.param(
        "--workspace auto",
        ["auto"],
        [],
        id="auto",
    ),
    # A name that starts with a dash: the same file, never read as an option.
    pytest.param(
        "--workspace -x.code-workspace",
        ["./-x.code-workspace"],
        [],
        id="a-name-that-starts-with-a-dash",
    ),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("ash_args, operands, rest", WORKSPACE_FORMS)
def test_a_workspace_in_ash_args_goes_to_the_workspace_subject(
    tmp_path, helps, ash_args, operands, rest
):
    ran = _run(tmp_path, helps, RUN_ASH, "3.9", _args(ash_args))

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [
        [*UVX_SCAN, "scan", "workspace", *operands, *OWN_OPTIONS, *rest]
    ], _output(ran)
    # The ASH was asked about the subject as it was asked about `fs`, from RUNNER_TEMP,
    # and the scan starts in the checkout.
    assert ran.probes == [FS_PROBE, _probe("workspace")], ran.probes
    assert ran.probe_dirs == [str(tmp_path / "runner_temp")] * 2, ran.probe_dirs
    assert ran.call_dirs == [str(tmp_path)], ran.call_dirs
    assert _routed("workspace") in ran.result.stderr, _output(ran)
    # The help the probe read is not printed into the step's log.
    assert "Usage:" not in _output(ran)


@pytest.mark.integration
@posix_only
def test_the_steps_own_options_come_before_the_rest_of_ash_args_and_betterleaks_after_it(
    tmp_path, helps
):
    # An absolute config, which the probes take as it is; a relative one is the
    # next test's.
    config = str(tmp_path / "ops" / "ash.yaml")
    # changed-files-only is refused beside a workspace, so the routed line never has it.
    env = _args(
        f"--workspace {WORKSPACE_FILE} --exclude-scanners grype",
        ASH_CONFIG=config,
        VERBOSE="--verbose",
        USE_BETTERLEAKS="true",
    )

    ran = _run(tmp_path, helps, RUN_ASH, "3.9", env)

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [
        [
            *UVX_SCAN,
            "scan",
            "workspace",
            WORKSPACE_FILE,
            *OWN_OPTIONS,
            "--config",
            config,
            "--verbose",
            "--exclude-scanners",
            "grype",
            *BETTERLEAKS_OPTIONS,
        ]
    ], _output(ran)
    # Each probe names the config the scan names, as the first one always did.
    assert ran.probes == [_probe("fs", config), _probe("workspace", config)], ran.probes


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "env, options",
    [
        pytest.param({}, OWN_OPTIONS, id="defaults"),
        pytest.param(
            {"VERBOSE": "--verbose"}, [*OWN_OPTIONS, "--verbose"], id="verbose"
        ),
        pytest.param(
            {"CHANGED_FILES_ONLY": "--changed-files-only", "BASE_REF": "0123abc"},
            [*OWN_OPTIONS, "--changed-files-only", "--base-ref", "0123abc"],
            id="changed-files-only",
        ),
        pytest.param(
            {"ASH_CONFIG": "ops/ash.yaml"},
            [*OWN_OPTIONS, "--config", "ops/ash.yaml"],
            id="config",
        ),
        pytest.param(
            {"FAIL_ON_FINDINGS_PARAM": "--no-fail-on-findings"},
            [
                "--no-fail-on-findings" if word == "--fail-on-findings" else word
                for word in OWN_OPTIONS
            ],
            id="no-fail",
        ),
        pytest.param(
            {"USE_BETTERLEAKS": "true"},
            [*OWN_OPTIONS, *BETTERLEAKS_OPTIONS],
            id="betterleaks",
        ),
        pytest.param(
            {"ASH_ARGS": "--exclude-scanners grype -c config"},
            [*OWN_OPTIONS, "--exclude-scanners", "grype", "-c", "config"],
            id="ash-args",
        ),
    ],
)
def test_both_spellings_pass_the_same_options(tmp_path, helps, env, options):
    """Both spellings pass the same *options* after the directory, and they are the
    ones each row names: the step's own, with the flag that a value of its env selects
    or the words of ash-args in the place the step gives them. Held only to each
    other, the two would agree on a flag that both dropped."""
    (new,) = _run(tmp_path / "new", helps, RUN_ASH, "3.9", {**SCAN_ENV, **env}).calls
    (old,) = _run(tmp_path / "old", helps, RUN_ASH, "3.8", {**SCAN_ENV, **env}).calls

    assert new == [*UVX_SCAN, "scan", "fs", ".", *options], new
    assert old == [*UVX_SCAN, "--source-dir", ".", *options], old


def _value_after(option: str, words: list[str]) -> str | None:
    """The word after *option* in *words*, which names it once at most."""
    found = [words[at + 1] for at, word in enumerate(words[:-1]) if word == option]
    assert len(found) <= 1, (option, words)
    return found[0] if found else None


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("written", ["relative", "absolute"])
@pytest.mark.parametrize(
    "step, env, asked",
    [
        pytest.param(RUN_ASH, _args(f"--workspace {WORKSPACE_FILE}"), 2, id="scan"),
        pytest.param(REPORT, {}, 1, id="report"),
    ],
)
def test_every_probe_names_the_checkouts_config_by_its_absolute_path(
    tmp_path, helps, step, env, asked, written
):
    """The probes start in RUNNER_TEMP, and the scan and the report in the checkout. A
    `config` input written relative to the checkout (`config: ops/ash.yaml`) names,
    from RUNNER_TEMP, a file that is not there. So each probe is given the checkout's
    file by its absolute path, as --config and as ASH_CONFIG, and so names the file its
    step's command names; a config that is absolute already (config-ref's copy) is
    passed as it is. This tree's `ash scan fs --help` reads no config (the next test),
    so for its ASH the path changes no answer. An ASH that read the config before its
    help would refuse a file it cannot open, and the step would stop with status 70
    for every caller with a relative config and no config-ref."""
    config = tmp_path / "ops" / "ash.yaml"
    config.parent.mkdir(parents=True)
    config.write_text("", encoding="utf-8")
    named = "ops/ash.yaml" if written == "relative" else str(config)

    ran = _run(tmp_path, helps, step, "3.9", {**env, "ASH_CONFIG": named})

    assert ran.result.returncode == 0, _output(ran)
    assert len(ran.probes) == len(ran.probe_configs) == asked, ran.probes
    for probe, in_env in zip(ran.probes, ran.probe_configs):
        for path in (_value_after("--config", probe.split()), in_env):
            assert path is not None and os.path.isabs(path), (
                f"a probe started in RUNNER_TEMP names {path!r}: {probe}"
            )
            assert os.path.samefile(path, config), (path, probe)
    # The command the step runs starts in the checkout, and names the same file.
    (call,), (call_dir,), (in_env,) = ran.calls, ran.call_dirs, ran.call_configs
    for path in (_value_after("--config", call), in_env):
        assert path is not None, call
        assert os.path.samefile(Path(call_dir, path), config), (path, call)


@pytest.mark.unit
def test_this_trees_fs_help_answers_whatever_file_its_config_names(
    tmp_path, monkeypatch
):
    """The premise of the test above, measured on this tree's own CLI, called as the
    rows that read its answers call it. From a directory that does not hold the file a
    relative --config names, as RUNNER_TEMP does not hold the checkout's, `ash scan fs
    --help` answers 0 and names `scan fs`, as it does for the file's absolute path:
    click acts on --help before it reads any other option, and the scan's callback
    returns before it reads a config when a subject runs. ASH_CONFIG is set as the
    probe sets it. A release whose help did read the config would make this fail, and
    the probes would then depend on the absolute path the test above gives them."""
    config = tmp_path / "checkout" / "ops" / "ash.yaml"
    config.parent.mkdir(parents=True)
    config.write_text("", encoding="utf-8")
    elsewhere = tmp_path / "runner_temp"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    for named in ("ops/ash.yaml", str(config)):
        result = CliRunner().invoke(
            app,
            ["scan", "fs", "--config", named, "--help"],
            prog_name="ash",
            env={"NO_COLOR": "1", "COLUMNS": "140", "ASH_CONFIG": named},
        )

        assert result.exit_code == 0, (named, result.output)
        assert "scan fs" in result.output, (named, result.output)
    assert not (elsewhere / "ops" / "ash.yaml").exists()


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "inputs",
    [
        pytest.param({}, id="verbose-off"),
        pytest.param(SCAN_ENV_OFF_DEFAULT, id="every-input-at-its-default"),
        pytest.param(
            {**SCAN_ENV_OFF_DEFAULT, "USE_BETTERLEAKS": "true"}, id="with-betterleaks"
        ),
    ],
)
@pytest.mark.parametrize(
    "ash_args, file, policy",
    [
        pytest.param(
            f"--workspace {WORKSPACE_FILE}",
            WORKSPACE_FILE,
            None,
            id="file",
        ),
        pytest.param(
            f"--workspace={WORKSPACE_FILE} --workspace-config policy.yaml",
            WORKSPACE_FILE,
            "policy.yaml",
            id="file-and-policy",
        ),
        pytest.param(
            "--workspace -x.code-workspace",
            "./-x.code-workspace",
            None,
            id="a-name-that-starts-with-a-dash",
        ),
    ],
)
def test_the_workspace_command_line_is_one_this_trees_cli_accepts(
    tmp_path, helps, engine, monkeypatch, ash_args, file, policy, inputs
):
    """The workspace scan the step runs is read by this tree's own ``ash scan
    workspace``, with the scan engine stubbed: the FILE is the workspace, the policy
    file is the workspace config, no option is refused, and no deprecation line is
    printed. It reads it with the step's own inputs at their defaults as well, where
    `verbose` adds `--verbose`, and with the three overrides use-betterleaks adds."""
    (call,) = _run(tmp_path, helps, RUN_ASH, "3.9", _args(ash_args, **inputs)).calls
    monkeypatch.chdir(tmp_path)

    result = _cli(call[len(UVX_SCAN) :])

    assert result.exit_code == 0, result.output
    (kwargs,) = engine.calls
    assert kwargs["workspace"] == file, kwargs
    assert kwargs.get("workspace_config") == policy, kwargs
    assert kwargs["fail_on_findings"] is True, kwargs
    assert kwargs["verbose"] is bool(inputs.get("VERBOSE")), kwargs
    overrides = BETTERLEAKS_OPTIONS[1::2] if inputs.get("USE_BETTERLEAKS") else []
    assert list(kwargs.get("config_overrides") or []) == overrides, kwargs
    assert not _prints_a_deprecation_line(result), result.output


@pytest.mark.unit
@pytest.mark.parametrize(
    "argv, variables",
    [
        pytest.param(
            ["scan", "fs", "--source-dir", ".", *OWN_OPTIONS], {}, id="source-dir-on-fs"
        ),
        pytest.param(
            ["scan", "workspace", *OWN_OPTIONS],
            {"ASH_WORKSPACE": WORKSPACE_FILE},
            id="workspace-from-the-variable",
        ),
    ],
)
def test_a_deprecated_spelling_prints_the_line_the_rows_look_for(
    engine, tmp_path, monkeypatch, argv, variables
):
    """The control for the checks that find no deprecation line in the scans the step
    runs: a deprecated spelling, run through the same CLI with the engine stubbed,
    prints the line where those checks look for it. It is printed before the engine
    is called, so the stub does not hide it."""
    monkeypatch.chdir(tmp_path)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)

    result = _cli(argv)

    assert result.exit_code == 0, result.output
    assert len(engine.calls) == 1, engine.calls
    assert _prints_a_deprecation_line(result), result.output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("shape", REFUSALS)
def test_a_workspace_stays_on_fs_when_its_ash_refuses_the_subject(
    tmp_path, helps, shape
):
    """The three answers the step reads as a refusal each leave ash-args as it was
    written, on `ash scan fs`, where the option is refused by name: it is not left out
    of the scan, and the step does not fail for it."""
    ash_args = f"--workspace {WORKSPACE_FILE} --workspace-config policy.yaml"

    ran = _run(
        tmp_path, helps, RUN_ASH, "3.9", _args(ash_args), subjects=_refusing(shape)
    )

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [
        [*UVX_SCAN, "scan", "fs", ".", *OWN_OPTIONS, *ash_args.split()]
    ], _output(ran)
    assert ran.probes == [FS_PROBE, _probe("workspace")], ran.probes
    assert _kept("workspace") in ran.result.stderr, _output(ran)


@pytest.mark.integration
@posix_only
def test_a_workspace_stays_on_fs_when_its_ash_answers_with_a_help_that_names_no_subject(
    tmp_path, helps
):
    """An answer to `ash scan workspace --help` that exits 0 with a help which does
    not name the subject (here the usage line of `ash scan` alone) is read as no
    subject, as a refusal is: ash-args stays on `fs` as it was written, for it to
    refuse by name, and the step does not fail."""
    ash_args = f"--workspace {WORKSPACE_FILE} --workspace-config policy.yaml"

    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args(ash_args),
        subjects={"workspace": (0, "\n Usage: ash scan [OPTIONS]\n")},
    )

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [
        [*UVX_SCAN, "scan", "fs", ".", *OWN_OPTIONS, *ash_args.split()]
    ], _output(ran)
    assert ran.probes == [FS_PROBE, _probe("workspace")], ran.probes
    assert _kept("workspace") in ran.result.stderr, _output(ran)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "release", ["3.8", "refusing", "refusing-otherwise", "no-name"]
)
def test_an_ash_without_fs_gets_ash_args_as_written_and_is_asked_no_more(
    tmp_path, helps, release
):
    """An ASH that has no `fs` has none of the subjects either: the older spelling
    takes every option of ash-args, and nothing but the first probe is asked."""
    ash_args = f"--workspace {WORKSPACE_FILE} --workspace-config policy.yaml"

    ran = _run(tmp_path, helps, RUN_ASH, release, _args(ash_args))

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [
        [*UVX_SCAN, "--source-dir", ".", *OWN_OPTIONS, *ash_args.split()]
    ], _output(ran)
    assert ran.probes == [FS_PROBE], ran.probes


#: What the step says when ash-args names a clone or an image and no directory, what it
#: adds when ash-args names a workspace beside it, and what it says instead when
#: ash-args names a directory with --source-dir beside a clone or an image.
NO_DIRECTORY = (
    "ash: scanning with 'ash scan fs' and no directory: ash-args names a clone or an "
    "image, which ASH scans in place of a directory"
)
WORKSPACE_BESIDE_ANOTHER_SOURCE = (
    "ash: scanning with 'ash scan fs' and ash-args as written: it names a workspace "
    "and a clone or an image, and no scan has both"
)
DIRECTORY_BESIDE_ANOTHER_SOURCE = (
    "ash: scanning with 'ash scan fs' and the directory ash-args names: it names a "
    "clone or an image as well, which ASH refuses beside a directory"
)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, path, words, workspace_said",
    [
        pytest.param(
            f"--workspace {WORKSPACE_FILE} --image alpine:3.20",
            None,
            ["--workspace", WORKSPACE_FILE, "--image", "alpine:3.20"],
            True,
            id="a-workspace-and-an-image",
        ),
        pytest.param(
            f"--workspace={WORKSPACE_FILE} --source-git {CLONE_URL}",
            None,
            [f"--workspace={WORKSPACE_FILE}", "--source-git", CLONE_URL],
            True,
            id="a-workspace-and-a-clone",
        ),
        pytest.param(
            f"--image alpine:3.20 --source-git {CLONE_URL}",
            None,
            ["--image", "alpine:3.20", "--source-git", CLONE_URL],
            False,
            id="an-image-and-a-clone",
        ),
        pytest.param(
            "--source-dir services/api --image alpine:3.20",
            "services/api",
            ["--image", "alpine:3.20"],
            False,
            id="a-directory-and-an-image",
        ),
        pytest.param(
            f"--source-dir=services/api --source-git {CLONE_URL}",
            "services/api",
            ["--source-git", CLONE_URL],
            False,
            id="a-directory-and-a-clone",
        ),
        pytest.param(
            "--image-archive images/app.tar --image-layout images/app-layout",
            None,
            [
                "--image-archive",
                "images/app.tar",
                "--image-layout",
                "images/app-layout",
            ],
            False,
            id="an-image-archive-and-an-image-layout",
        ),
        pytest.param(
            "--image alpine:3.20 --archive source.zip",
            None,
            ["--image", "alpine:3.20", "--archive", "source.zip"],
            False,
            id="an-image-and-an-archive",
        ),
    ],
)
def test_what_names_two_sources_stays_on_fs_as_written(
    tmp_path, helps, ash_args, path, words, workspace_said
):
    """No scan has two subjects, and a directory named with --source-dir is a scan of
    that directory: the options stay on `fs` as written, for it to refuse by name, and
    the ASH is not asked about a subject. The ASH here has all three, so only the
    step's own rule keeps them there. Two different image options, an image archive and
    an image layout, are two sources as well, and so are an image and a zip of source
    (`--archive`): the step leaves each pair to ASH as written. A clone or an image
    takes the place of the directory, so `fs` is given none unless --source-dir names
    one; the step says so, and when a workspace is named beside it, says that too."""
    ran = _run(
        tmp_path, helps, RUN_ASH, "3.9", _args(ash_args), subjects=_wave_2_subjects()
    )

    assert ran.result.returncode == 0, _output(ran)
    where = [] if path is None else [path]
    assert ran.calls == [[*UVX_SCAN, "scan", "fs", *where, *OWN_OPTIONS, *words]], (
        _output(ran)
    )
    assert ran.probes == [FS_PROBE], ran.probes
    assert (NO_DIRECTORY in ran.result.stderr) is (path is None), _output(ran)
    assert (WORKSPACE_BESIDE_ANOTHER_SOURCE in ran.result.stderr) is workspace_said, (
        _output(ran)
    )
    beside_a_directory = DIRECTORY_BESIDE_ANOTHER_SOURCE in ran.result.stderr
    assert beside_a_directory is (path is not None), _output(ran)


#: ash-args that names a workspace no scan can take, the position of the word the step
#: names in its refusal, and what the refusal says. ASH refuses each however the step
#: runs the scan; the step refuses it first, before a probe, as it refuses a bare word.
#: WORKSPACE_FORMS holds the controls: the same options in the shapes a scan takes.
WORKSPACES_NO_SCAN_CAN_TAKE = [
    pytest.param(
        "--workspace a --workspace b",
        3,
        "--workspace for the second time",
        id="named-twice",
    ),
    pytest.param(
        "--workspace=a --workspace=b",
        2,
        "--workspace for the second time",
        id="named-twice-with-equals",
    ),
    pytest.param(
        "--workspace a --workspace=b",
        3,
        "--workspace for the second time",
        id="named-twice-in-both-spellings",
    ),
    pytest.param(
        "--verbose --workspace a --exclude-scanners grype --workspace b",
        6,
        "--workspace for the second time",
        id="named-twice-among-other-options",
    ),
    pytest.param(
        "--source-dir d --workspace f",
        3,
        "--workspace, named beside --source-dir",
        id="a-directory-first",
    ),
    pytest.param(
        "--workspace f --source-dir d",
        1,
        "--workspace, named beside --source-dir",
        id="a-directory-after",
    ),
    pytest.param(
        "--source-dir=d --workspace=f",
        2,
        "--workspace, named beside --source-dir",
        id="a-directory-with-equals",
    ),
    pytest.param(
        "--workspace-config policy.yaml",
        1,
        "--workspace-config with no --workspace",
        id="a-qualifier-alone",
    ),
    pytest.param(
        "--verbose --workspace-config=policy.yaml",
        2,
        "--workspace-config with no --workspace",
        id="a-qualifier-alone-with-equals",
    ),
    pytest.param(
        "--workspace-config policy.yaml --source-dir d",
        1,
        "--workspace-config with no --workspace",
        id="a-qualifier-and-a-directory",
    ),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release", ["3.9", "3.8"])
@pytest.mark.parametrize("ash_args, position, said", WORKSPACES_NO_SCAN_CAN_TAKE)
def test_a_workspace_no_scan_can_take_is_refused_by_position_before_any_probe(
    tmp_path, helps, ash_args, position, said, release
):
    """The workspace subject takes one FILE and no directory, and its policy file only
    with it. On `fs` none of these options exists, and an ASH older than 3.9 gets the
    step's own --source-dir, which it refuses beside --workspace. So no ASH takes
    them, and the step refuses them itself instead of ending the step after a probe
    and a `--reinstall`: it asks the ASH nothing, whichever release it is, and prints
    one error that names the word by its position."""
    ran = _run(tmp_path, helps, RUN_ASH, release, _args(ash_args))

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(f"::error::ash-args word {position} is --workspace"), (
        command
    )
    assert said in command, command


#: ash-args with an option that takes a value and has nothing after its equals sign,
#: the position of that word, and the option. An empty value is no value, so the step
#: refuses each by position, as it refuses an option with no word after it;
#: ``--source-dir=`` keeps its own refusal. WORKSPACE_FORMS and IMAGE_AND_CLONE_FORMS
#: hold the controls: the same options with a value.
NOTHING_AFTER_THE_EQUALS_SIGN = [
    pytest.param(
        f"--workspace {WORKSPACE_FILE} --workspace=",
        3,
        "--workspace",
        id="an-empty-second-workspace",
    ),
    pytest.param(
        f"--workspace= --workspace {WORKSPACE_FILE}",
        1,
        "--workspace",
        id="an-empty-first-workspace",
    ),
    pytest.param(
        "--workspace-config=", 1, "--workspace-config", id="an-empty-policy-file"
    ),
    pytest.param("--verbose --config=", 2, "--config", id="an-empty-config"),
    pytest.param(
        "--exclude-scanners grype --output-dir=",
        3,
        "--output-dir",
        id="an-empty-output-dir",
    ),
    pytest.param("--image=", 1, "--image", id="an-empty-image"),
    pytest.param("--source-git=", 1, "--source-git", id="an-empty-clone"),
    pytest.param("--image-archive=", 1, "--image-archive", id="an-empty-image-archive"),
    pytest.param("--image-layout=", 1, "--image-layout", id="an-empty-image-layout"),
    pytest.param(
        f"--source-git {CLONE_URL} --git-ref=",
        3,
        "--git-ref",
        id="an-empty-git-ref-beside-a-clone",
    ),
    pytest.param("--archive=", 1, "--archive", id="an-empty-archive"),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release", ["3.9", "3.8"])
@pytest.mark.parametrize("ash_args, position, option", NOTHING_AFTER_THE_EQUALS_SIGN)
def test_an_option_with_nothing_after_its_equals_sign_is_refused_by_position(
    tmp_path, helps, ash_args, position, option, release
):
    """An option that takes a value and has nothing after its equals sign gives the
    option an empty value, which ASH would take for one: a workspace scan reads an
    empty `--config=` as no config, and an empty `--workspace=` beside a workspace
    reaches its subject as an option it does not have. The step refuses the word by
    position, as it refuses an option with no word after it, before any probe and
    whatever the release, and prints one error that names the option."""
    ran = _run(tmp_path, helps, RUN_ASH, release, _args(ash_args))

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(
        f"::error::ash-args word {position} is {option}"
        " with nothing after its equals sign"
    ), command


@pytest.mark.integration
@posix_only
def test_an_empty_workspace_is_refused_by_position_before_any_probe(tmp_path, helps):
    """An empty value names no workspace and gives the option no value. Passed on as it
    was written, `fs` would get the checkout and refuse the word only after the probe
    and a `--reinstall`, so the step refuses it by position, as it refuses an option
    with no word after it, and asks the ASH nothing."""
    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args("--workspace="),
        subjects=_wave_2_subjects(),
    )

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(
        "::error::ash-args word 1 is --workspace with nothing after its equals sign"
    ), command


@pytest.mark.integration
@posix_only
def test_an_empty_policy_file_beside_a_workspace_is_refused_by_position(
    tmp_path, helps
):
    """An empty `--workspace-config=` names no policy file and gives the option no
    value. Routed with the workspace beside it, the scan would read the empty word as
    the policy file's path, so the step refuses it by position before any probe, as it
    refuses an option with no word after it."""
    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args(f"--workspace {WORKSPACE_FILE} --workspace-config="),
    )

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(
        "::error::ash-args word 3 is --workspace-config"
        " with nothing after its equals sign"
    ), command


@pytest.mark.integration
@posix_only
def test_a_subject_probe_that_gets_no_answer_stops_the_step(tmp_path, helps):
    """The probe failed in a way that is not a refusal of the subject: here uvx could
    not fetch the source, after two lines that would be workflow commands. Nothing says
    whether the ASH has the subject, so the step ends with status 70 and the end of what
    the probe printed, and scans with neither command."""
    printed = (
        "::warning::planted by the probe\n"
        "##[warning]planted too\n"
        "error: Failed to fetch the source\n"
    )

    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args(f"--workspace {WORKSPACE_FILE}"),
        subjects={"workspace": (1, printed)},
    )

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    could_not_tell = "Could not tell whether the ASH this workflow installs has"
    assert f"{could_not_tell} 'ash scan workspace'" in output
    assert "'ash scan workspace --help' exited 1" in output
    assert "error: Failed to fetch the source" in output
    # What the probe printed is shown, and is not read as a workflow command.
    assert "planted by the probe" in output and "planted too" in output
    (own,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert own.startswith("::error::Could not tell whether the ASH"), own


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "status", [2, ASH_EXIT_USAGE_ERROR], ids=["exit-2", "usage-error-code"]
)
def test_a_subject_probe_refused_with_another_usage_error_stops_the_step(
    tmp_path, helps, status
):
    """A usage error that refuses something other than the subject, here a `--config`
    path the probe does not name, says nothing about whether the ASH has the subject,
    though its usage line names it. It is no answer at click's status 2 or at the
    status this tree gives a usage error: the step ends with status 70 and the end of
    what the probe printed, and scans with neither command."""
    printed = (
        "Usage: ash scan workspace [OPTIONS] FILE\n"
        "Try 'ash scan workspace --help' for help.\n\n"
        "Error: Invalid value for '--config': Path 'ops/ash.yaml' does not exist.\n"
    )

    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args(f"--workspace {WORKSPACE_FILE}"),
        subjects={"workspace": (status, printed)},
    )

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    assert ran.probes == [FS_PROBE, _probe("workspace")], ran.probes
    output = _output(ran)
    could_not_tell = "Could not tell whether the ASH this workflow installs has"
    assert f"{could_not_tell} 'ash scan workspace'" in output
    assert f"'ash scan workspace --help' exited {status}" in output
    assert "Invalid value for '--config'" in output


@pytest.mark.integration
@posix_only
def test_a_failed_subject_probe_shows_its_last_twenty_lines_and_no_others(
    tmp_path, helps
):
    printed = "".join(f"probe line {number:02d}\n" for number in range(1, 26))

    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args(f"--workspace {WORKSPACE_FILE}"),
        subjects={"workspace": (1, printed)},
    )

    assert ran.result.returncode == 70, _output(ran)
    assert ran.calls == [], ran.calls
    output = _output(ran)
    for number in range(6, 26):
        assert f"probe line {number:02d}" in output, (number, output)
    for number in range(1, 6):
        assert f"probe line {number:02d}" not in output, (number, output)


def _plain(value):
    """*value* as a list when the CLI hands it over as a list or a tuple."""
    return list(value) if isinstance(value, (list, tuple)) else value


#: The forms in which ash-args names an image or a clone, with what this tree's `ash
#: scan fs` hands the engine for each: the option's name there, and its value.
IMAGE_AND_CLONE_FORMS = [
    pytest.param("--image alpine:3.20", {"image": ["alpine:3.20"]}, id="image"),
    pytest.param("--image=alpine:3.20", {"image": ["alpine:3.20"]}, id="image-equals"),
    pytest.param(
        "--image-archive images/app.tar",
        {"image_archive": "images/app.tar"},
        id="image-archive",
    ),
    pytest.param(
        "--image-layout=images/app-layout",
        {"image_layout": "images/app-layout"},
        id="image-layout-equals",
    ),
    pytest.param(f"--source-git {CLONE_URL}", {"source_git": CLONE_URL}, id="clone"),
    pytest.param(
        f"--source-git={CLONE_URL} --git-ref main --git-depth 1",
        {"source_git": CLONE_URL, "git_ref": "main", "git_depth": 1},
        id="clone-ref-and-depth",
    ),
    pytest.param(
        f"--git-depth 1 --source-git {CLONE_URL}",
        {"source_git": CLONE_URL, "git_depth": 1},
        id="depth-first",
    ),
]

#: What the stand-in plays when a row says what ASH it asks: this tree, which has no
#: image or git subject, or an ASH that has both as well as the workspace.
ASKED_ASH = ["this-tree", "an-ash-with-the-subjects"]


def _subjects_of(asked: str) -> dict[str, tuple[int, str]] | None:
    return _wave_2_subjects() if asked == "an-ash-with-the-subjects" else None


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("asked", ASKED_ASH)
@pytest.mark.parametrize("ash_args, handed", IMAGE_AND_CLONE_FORMS)
def test_an_image_or_a_clone_is_scanned_by_fs_with_no_directory(
    tmp_path, helps, ash_args, handed, asked
):
    """Beside a directory `ash scan fs` refuses a clone and an image ("--source-git
    cannot be combined with the PATH argument"), so a step that gave it the checkout
    as well made every such scan fail with exit 5 before anything was cloned or
    scanned. The clone or the image takes the directory's place: `fs` is given none,
    and ash-args as written. No ASH has a subject of its own for them, so the step asks
    about none, whatever the ASH it plays would answer."""
    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        "3.9",
        _args(ash_args),
        subjects=_subjects_of(asked),
    )

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [[*UVX_SCAN, "scan", "fs", *OWN_OPTIONS, *ash_args.split()]], (
        _output(ran)
    )
    assert ran.probes == [FS_PROBE], ran.probes
    assert NO_DIRECTORY in ran.result.stderr, _output(ran)
    assert WORKSPACE_BESIDE_ANOTHER_SOURCE not in ran.result.stderr, _output(ran)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("ash_args, handed", IMAGE_AND_CLONE_FORMS)
def test_the_image_or_clone_command_line_is_one_this_trees_fs_accepts(
    tmp_path, helps, engine, monkeypatch, ash_args, handed
):
    """The command line the step makes, run through this tree's own `ash scan fs` with
    the scan engine stubbed: with no directory beside it the clone or the image is
    accepted and handed to the engine as it was written (the command line before the
    step stopped giving `fs` the checkout is a usage error, exit 5), and the
    workflow's own options reach it as they do for a directory."""
    (call,) = _run(tmp_path, helps, RUN_ASH, "3.9", _args(ash_args)).calls
    monkeypatch.chdir(tmp_path)

    result = _cli(call[len(UVX_SCAN) :])

    assert result.exit_code == 0, result.output
    (kwargs,) = engine.calls
    for name, value in handed.items():
        assert _plain(kwargs[name]) == value, (name, kwargs)
    assert kwargs["fail_on_findings"] is True, kwargs
    assert not _prints_a_deprecation_line(result), result.output


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "release, ash_args, asked, words",
    [
        pytest.param(
            "3.9", "", "this-tree", ["scan", "fs", ".", *OWN_OPTIONS], id="3.9"
        ),
        pytest.param(
            "3.8", "", "this-tree", ["--source-dir", ".", *OWN_OPTIONS], id="3.8"
        ),
        pytest.param(
            "3.9",
            f"--workspace {WORKSPACE_FILE}",
            "this-tree",
            ["scan", "workspace", WORKSPACE_FILE, *OWN_OPTIONS],
            id="workspace",
        ),
        pytest.param(
            "3.9",
            "--image alpine:3.20",
            "an-ash-with-the-subjects",
            ["scan", "fs", *OWN_OPTIONS, "--image", "alpine:3.20"],
            id="image",
        ),
    ],
)
def test_the_scans_exit_status_is_the_steps(
    tmp_path, helps, release, ash_args, asked, words
):
    """Findings exit 2, and the probes in front of the scan must not change the
    verdict, on each command the step can run the scan with: `fs`, the older
    spelling, the `workspace` subject, and `fs` with an image and no directory."""
    ran = _run(
        tmp_path,
        helps,
        RUN_ASH,
        release,
        {**_args(ash_args), "UVX_EXIT": "2"},
        subjects=_subjects_of(asked),
    )

    assert ran.result.returncode == 2, _output(ran)
    assert ran.calls == [[*UVX_SCAN, *words]], _output(ran)


OTHER_CLONE_URL = "https://example.invalid/other.git"


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args",
    [
        pytest.param("--image -x", id="an-image-that-starts-with-a-dash"),
        pytest.param("--source-git -x", id="a-clone-that-starts-with-a-dash"),
        pytest.param(
            "--image alpine:3.20 --exclude-scanners grype,trivy",
            id="a-comma-in-another-options-value",
        ),
    ],
)
def test_the_step_reads_no_value_of_an_image_or_a_clone(tmp_path, helps, ash_args):
    """The step notes that an image or a clone is named and judges no value of one that
    it has (a value that starts with a dash): each word goes to `fs` as it was written,
    with no directory. An empty value is no value, and the step refuses it
    (NOTHING_AFTER_THE_EQUALS_SIGN). A comma in the value of another option, beside one
    `--image`, names no second image, and the step routes it the same way."""
    ran = _run(
        tmp_path, helps, RUN_ASH, "3.9", _args(ash_args), subjects=_wave_2_subjects()
    )

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [[*UVX_SCAN, "scan", "fs", *OWN_OPTIONS, *ash_args.split()]], (
        _output(ran)
    )
    assert ran.probes == [FS_PROBE], ran.probes
    assert NO_DIRECTORY in ran.result.stderr, _output(ran)


#: What each refusal of a second image or clone tells the caller to do.
ONE_IMAGE_PER_JOB = "so scan one image per job"
ONE_CLONE = "A scan takes one clone, so name it once."
ONE_IMAGE_ARCHIVE = "A scan takes one image archive, so name it once."
ONE_IMAGE_LAYOUT = "A scan takes one image layout, so name it once."
ONE_ARCHIVE = "A scan takes one archive, so name it once."

#: ash-args that names a second image, clone or archive, the position of the word the
#: step names in its refusal, what that word is, and what the refusal says to do. A
#: comma in the value of an `--image` is named at that `--image`, and a repeated option
#: at its second word; where ash-args has both, the one that comes first is named.
#: IMAGE_AND_CLONE_FORMS holds the controls: the same options named once.
SECOND_IMAGES_AND_CLONES = [
    pytest.param(
        "--image alpine:3.20 --image debian:12",
        3,
        "--image for the second time",
        ONE_IMAGE_PER_JOB,
        id="two-images",
    ),
    pytest.param(
        "--image=alpine:3.20 --image=debian:12",
        2,
        "--image for the second time",
        ONE_IMAGE_PER_JOB,
        id="two-images-with-equals",
    ),
    pytest.param(
        "--verbose --image alpine:3.20 --exclude-scanners grype --image debian:12",
        6,
        "--image for the second time",
        ONE_IMAGE_PER_JOB,
        id="two-images-among-other-options",
    ),
    pytest.param(
        "--image alpine:3.20,debian:12",
        1,
        "--image with a comma in its value",
        ONE_IMAGE_PER_JOB,
        id="an-image-list",
    ),
    pytest.param(
        "--image=alpine:3.20,debian:12",
        1,
        "--image with a comma in its value",
        ONE_IMAGE_PER_JOB,
        id="an-image-list-with-equals",
    ),
    pytest.param(
        "--image alpine:3.20,debian:12 --image redis:7",
        1,
        "--image with a comma in its value",
        ONE_IMAGE_PER_JOB,
        id="an-image-list-and-another-image",
    ),
    pytest.param(
        "--image alpine:3.20 --image debian:12,redis:7",
        3,
        "--image for the second time",
        ONE_IMAGE_PER_JOB,
        id="an-image-and-a-second-image-list",
    ),
    pytest.param(
        "--source-dir services/api --image alpine:3.20 --image debian:12",
        5,
        "--image for the second time",
        ONE_IMAGE_PER_JOB,
        id="a-directory-and-two-images",
    ),
    pytest.param(
        f"--source-git {CLONE_URL} --source-git {OTHER_CLONE_URL}",
        3,
        "--source-git for the second time",
        ONE_CLONE,
        id="a-clone-named-twice",
    ),
    pytest.param(
        f"--source-git={CLONE_URL} --source-git {OTHER_CLONE_URL}",
        2,
        "--source-git for the second time",
        ONE_CLONE,
        id="a-clone-named-twice-in-both-spellings",
    ),
    pytest.param(
        f"--git-depth 1 --source-git {CLONE_URL} --git-ref main "
        f"--source-git {OTHER_CLONE_URL}",
        7,
        "--source-git for the second time",
        ONE_CLONE,
        id="a-clone-named-twice-among-other-options",
    ),
    pytest.param(
        "--image-archive images/app.tar --image-archive images/other.tar",
        3,
        "--image-archive for the second time",
        ONE_IMAGE_ARCHIVE,
        id="an-image-archive-named-twice",
    ),
    pytest.param(
        "--image-layout=images/app-layout --image-layout=images/other-layout",
        2,
        "--image-layout for the second time",
        ONE_IMAGE_LAYOUT,
        id="an-image-layout-named-twice-with-equals",
    ),
    pytest.param(
        "--archive source.zip --archive=other.zip",
        3,
        "--archive for the second time",
        ONE_ARCHIVE,
        id="an-archive-named-twice",
    ),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release", ["3.9", "3.8"])
@pytest.mark.parametrize("ash_args, position, said, why", SECOND_IMAGES_AND_CLONES)
def test_a_second_image_or_clone_is_refused_by_position_before_any_probe(
    tmp_path, helps, ash_args, position, said, why, release
):
    """ASH scans two or more images as a batch, whether `--image` is repeated or holds
    a comma list, and writes each image's reports to a directory of its own under the
    output directory. The summary and artifact steps after the scan read one scan's
    layout (`reports/` and `ash_aggregated_results.json` in the output directory), so
    a batch would scan and the job would then fail with no report collected, though
    every image was clean. `--source-git`, `--image-archive`, `--image-layout` and
    `--archive` take one value each and the CLI checks no repeat: click keeps the last,
    so only the last would be scanned and nothing would say the others were dropped. The
    step refuses each by position, before any probe and whatever the release: it asks
    the ASH nothing and prints one error that names the word."""
    ran = _run(tmp_path, helps, RUN_ASH, release, _args(ash_args))

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(f"::error::ash-args word {position} is {said}"), command
    assert why in command, command


#: ash-args that names a workspace, a clone, an image or an archive, the position of the
#: word the step names in its refusal while changed-files-only is on, and that word.
#: WORKSPACE_FORMS and IMAGE_AND_CLONE_FORMS hold the controls: the same options with
#: changed-files-only off, which the step routes.
CHANGED_FILES_BESIDE_ANOTHER_SOURCE = [
    pytest.param(f"--workspace {WORKSPACE_FILE}", 1, "--workspace", id="a-workspace"),
    pytest.param(
        f"--verbose --workspace={WORKSPACE_FILE}",
        2,
        "--workspace",
        id="a-workspace-with-equals-among-other-options",
    ),
    pytest.param(
        f"--workspace-config policy.yaml --workspace {WORKSPACE_FILE}",
        3,
        "--workspace",
        id="a-workspace-after-its-policy-file",
    ),
    pytest.param(f"--source-git {CLONE_URL}", 1, "--source-git", id="a-clone"),
    pytest.param("--image alpine:3.20", 1, "--image", id="an-image"),
    pytest.param(
        "--exclude-scanners grype --image-archive images/app.tar",
        3,
        "--image-archive",
        id="an-image-archive-among-other-options",
    ),
    pytest.param(
        "--image-layout=images/app-layout", 1, "--image-layout", id="an-image-layout"
    ),
    pytest.param("--archive source.zip", 1, "--archive", id="an-archive"),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("release", ["3.9", "3.8"])
@pytest.mark.parametrize(
    "ash_args, position, option", CHANGED_FILES_BESIDE_ANOTHER_SOURCE
)
def test_changed_files_only_beside_another_source_is_refused_by_position(
    tmp_path, helps, ash_args, position, option, release
):
    """The base of changed-files-only is checked only against the checkout. A workspace
    scan diffs each project in that project's own repository and reports every finding
    of a project whose repository does not have the base, and a clone, an image or an
    archive is scanned in place of the checkout. So with changed-files-only on the
    step refuses the word that names any of them, by position, before any probe and
    whatever the release, rather than let a scan report more than the diff."""
    env = _args(ash_args, CHANGED_FILES_ONLY="--changed-files-only", BASE_REF="0123abc")

    ran = _run(tmp_path, helps, RUN_ASH, release, env)

    assert ran.result.returncode == 1, _output(ran)
    assert ran.probes == [] and ran.calls == [], (ran.probes, ran.calls)
    (command,) = ga.workflow_command_lines(ran.result.stdout, ran.result.stderr)
    assert command.startswith(
        f"::error::ash-args word {position} is {option},"
        " named with changed-files-only on."
    ), command


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("ash_args", ["--git-depth 1", "--git-ref main"])
def test_a_git_qualifier_alone_names_no_clone_and_leaves_the_directory(
    tmp_path, helps, ash_args
):
    """`--git-ref` and `--git-depth` only qualify a clone. With no clone named they name
    nothing to scan in place of the directory, so `fs` keeps the checkout and ASH
    refuses the option, which needs a `--source-git` beside it."""
    ran = _run(
        tmp_path, helps, RUN_ASH, "3.9", _args(ash_args), subjects=_wave_2_subjects()
    )

    assert ran.result.returncode == 0, _output(ran)
    assert ran.calls == [
        [*UVX_SCAN, "scan", "fs", ".", *OWN_OPTIONS, *ash_args.split()]
    ], _output(ran)
    assert ran.probes == [FS_PROBE], ran.probes
    assert NO_DIRECTORY not in ran.result.stderr, _output(ran)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, option",
    [
        pytest.param(
            f"--source-dir services/api --source-git {CLONE_URL}",
            "--source-git",
            id="clone",
        ),
        pytest.param(
            "--source-dir=services/api --image alpine:3.20", "--image", id="image"
        ),
        pytest.param(
            "--source-dir services/api --image-archive images/app.tar",
            "--image-archive",
            id="image-archive",
        ),
        pytest.param(
            "--source-dir=services/api --image-layout images/app-layout",
            "--image-layout",
            id="image-layout",
        ),
    ],
)
def test_a_directory_named_beside_a_clone_or_an_image_stays_and_ash_refuses_the_pair(
    tmp_path, helps, engine, monkeypatch, ash_args, option
):
    """With a --source-dir the step gives `fs` the directory, as it always did, and
    `fs` refuses a directory beside a clone or an image, naming the option, before the
    engine runs. The step does not choose between the two: dropping either would scan
    a tree the caller did not mean."""
    ran = _run(tmp_path, helps, RUN_ASH, "3.9", _args(ash_args))
    (call,) = ran.calls
    monkeypatch.chdir(tmp_path)

    result = _cli(call[len(UVX_SCAN) :])

    assert call[len(UVX_SCAN) : len(UVX_SCAN) + 3] == ["scan", "fs", "services/api"]
    assert DIRECTORY_BESIDE_ANOTHER_SOURCE in ran.result.stderr, _output(ran)
    assert NO_DIRECTORY not in ran.result.stderr, _output(ran)
    assert result.exit_code != 0, result.output
    assert option in result.output, result.output
    assert engine.calls == [], engine.calls


#: What the step says for an archive that ash-args names in place of the directory,
#: beside a workspace, and beside a directory: the lines it prints for a clone or an
#: image, naming an archive instead.
NO_DIRECTORY_FOR_AN_ARCHIVE = (
    "ash: scanning with 'ash scan fs' and no directory: ash-args names an archive, "
    "which ASH scans in place of a directory"
)
WORKSPACE_BESIDE_AN_ARCHIVE = (
    "ash: scanning with 'ash scan fs' and ash-args as written: it names a workspace "
    "and an archive, and no scan has both"
)
DIRECTORY_BESIDE_AN_ARCHIVE = (
    "ash: scanning with 'ash scan fs' and the directory ash-args names: it names an "
    "archive as well, which ASH refuses beside a directory"
)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, path, words, said",
    [
        pytest.param(
            "--archive source.zip",
            None,
            ["--archive", "source.zip"],
            NO_DIRECTORY_FOR_AN_ARCHIVE,
            id="an-archive",
        ),
        pytest.param(
            "--archive=source.zip",
            None,
            ["--archive=source.zip"],
            NO_DIRECTORY_FOR_AN_ARCHIVE,
            id="an-archive-with-equals",
        ),
        pytest.param(
            f"--workspace {WORKSPACE_FILE} --archive source.zip",
            None,
            ["--workspace", WORKSPACE_FILE, "--archive", "source.zip"],
            WORKSPACE_BESIDE_AN_ARCHIVE,
            id="a-workspace-and-an-archive",
        ),
        pytest.param(
            "--source-dir services/api --archive source.zip",
            "services/api",
            ["--archive", "source.zip"],
            DIRECTORY_BESIDE_AN_ARCHIVE,
            id="a-directory-and-an-archive",
        ),
    ],
)
def test_an_archive_takes_the_place_of_the_directory_as_a_clone_does(
    tmp_path, helps, ash_args, path, words, said
):
    """`ash scan fs --archive FILE` scans a zip in place of a directory and refuses a
    PATH beside it, as it refuses one beside a clone or an image. So the step gives
    `fs` no directory for an archive, keeps a directory that --source-dir names for ASH
    to refuse the pair, and leaves a workspace named beside it as written. It asks
    about no subject, and says on stderr which it did, naming the archive as such. The
    ash-args tests run this command line through this tree's CLI."""
    ran = _run(
        tmp_path, helps, RUN_ASH, "3.9", _args(ash_args), subjects=_wave_2_subjects()
    )

    assert ran.result.returncode == 0, _output(ran)
    where = [] if path is None else [path]
    assert ran.calls == [[*UVX_SCAN, "scan", "fs", *where, *OWN_OPTIONS, *words]], (
        _output(ran)
    )
    assert ran.probes == [FS_PROBE], ran.probes
    assert said in ran.result.stderr, _output(ran)
    assert (NO_DIRECTORY_FOR_AN_ARCHIVE in ran.result.stderr) is (path is None), (
        _output(ran)
    )
    assert NO_DIRECTORY not in ran.result.stderr, _output(ran)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, subjects_of",
    [
        pytest.param(
            f"--workspace {WORKSPACE_FILE}",
            lambda: _refusing("not-a-subject"),
            id="a-workspace-its-ash-has-no-subject-for",
        ),
        pytest.param(
            f"--workspace {WORKSPACE_FILE} --source-git {CLONE_URL}",
            _wave_2_subjects,
            id="a-workspace-beside-a-clone",
        ),
    ],
)
def test_a_workspace_left_on_fs_is_refused_by_name_and_never_dropped(
    tmp_path, helps, engine, monkeypatch, ash_args, subjects_of
):
    """The command line the step makes when the workspace stays on `fs`, run through
    this tree's `ash scan fs`: it refuses the option, naming it, before the engine
    runs. A step that dropped the option would scan the checkout, or the clone,
    instead."""
    (call,) = _run(
        tmp_path, helps, RUN_ASH, "3.9", _args(ash_args), subjects=subjects_of()
    ).calls
    monkeypatch.chdir(tmp_path)

    result = _cli(call[len(UVX_SCAN) :])

    assert result.exit_code != 0, result.output
    assert "--workspace" in result.output, result.output
    assert engine.calls == [], engine.calls
