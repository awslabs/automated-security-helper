# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The reusable workflow's ash-args holds options only.

Why this file exists
--------------------
The Run ASH step of run-ash-security-scan.yml passes its own options first
(--source-dir, --output-dir, --fail-on-findings, --mode, --changed-files-only and
--base-ref) and ash-args after them. `ash` is a click group whose callback is the scan
(cli/main.py) and which returns early when a subcommand is invoked (cli/scan.py). Click
reads the first bare word after the group's options as the name of a subcommand. So
a bare word in ash-args such as `scan` would select a subcommand that gets the
caller's words alone, without the workflow's --output-dir, --fail-on-findings and
--changed-files-only; the step refuses it, so the scan always runs with the
workflow's output directory and its findings gate. A bare word after a flag
(`--verbose scan`) is a subcommand name just the same.

Refusing every word that names a subcommand, wherever it stands, would refuse
option values too, which click reads as values, not commands: `--phases` is a
choice of convert, scan, report and inspect (cli/scan.py), so `--phases scan --phases
report` would be refused, as would `--output-dir report`, `--base-ref merge` and
`--config config`. The step reads the words as click does: the word after an option that
takes a value is that option's value (`--phases scan`, `-c config`; for clustered short
options, the first letter that takes a value takes the rest of the word, or the next
word when it is last), and every other word must be an option.

What is asserted
----------------
* An ash-args holding a bare word, one that is neither an option nor an option's
  value, fails the step with exactly one `::` line before uvx starts, whatever the word
  names: a subcommand after a flag (`--verbose scan`), every subcommand ash registers,
  a word after `--phases scan`, and `--` (after which click reads every word as bare).
* An option that takes a value, with no word after it (`--config`, `-vc`,
  `--source-dir`), fails the step the same way: passed on, it would take the next option
  the step adds as its value. So does one with nothing after its equals sign
  (`--config=`, `--workspace=`): an empty value is no value.
* `--cli-json-input`, written either way, fails the step the same way, named by the
  position of its word: it hands `ash scan fs` a document of parameters, and the step
  checks ash-args word by word, so a mode, a directory or a workspace set inside the
  document would reach ASH past every check the step makes. The word after another
  option that takes a value is that value, though it is spelled `--cli-json-input`.
* `--help`, `--version` and `-h` fail the step the same way, named by the position of
  their word: ASH answers the first two and exits 0 before it scans, so the step would
  pass with nothing scanned and the job would fail later, in the steps that read what
  a scan writes, with errors that do not name the word. ASH refuses `-h`, which it does
  not define, only after the probe and the install. The word after an option that
  takes a value is that value, though it is spelled `--help`.
* Options whose values name a subcommand reach uvx unchanged, after the workflow's own
  options, and ash's own CLI parses that command line, strictly as a run does (an
  option the command lacks, or a value its type refuses, is a failure here too), as the
  scan with the workflow's options: no subcommand, --fail-on-findings set, the checkout
  as the directory.
* What the workflow adds from its own inputs (--config, --verbose, --changed-files-only
  with --base-ref, and the three --config-overrides of the betterleaks switch) reaches
  uvx in order and is parsed by `ash` and by `ash scan fs` alike, and by
  `ash scan workspace` when ash-args names a workspace (changed-files-only is refused
  beside one).
* A directory named in ash-args (`--source-dir sub`) is the directory scanned, on both
  spellings.
* A workspace named in ash-args (`--workspace FILE`, with `--workspace-config`) goes to
  the `workspace` subject of an ASH whose help for it names it: the step runs `ash scan
  workspace FILE` with the workflow's options, and this tree's own CLI reads that
  command line strictly, as the scan of that workspace with its policy file. An ASH
  that does not have the subject keeps ash-args as it was written, on the spelling it
  has, where `ash scan fs` refuses `--workspace` by name and the `ash` group hands it
  on to the engine; it is never dropped. A workspace that no scan takes is refused by
  the step itself, by the position of its word, before the ASH is asked anything: one
  named twice, one named beside --source-dir, and --workspace-config with no
  --workspace. A workspace named beside a clone or an image is not routed: the options
  stay as written, for ASH to refuse.
* A clone, an image or an archive named in ash-args (`--source-git`, `--image`,
  `--image-archive`, `--image-layout`, `--archive`) is what `ash scan fs` scans in place
  of the checkout: the step gives `fs` no directory and ash-args as it was written,
  which this tree's own CLI accepts, where a directory beside them is refused with a
  usage error. With a --source-dir named as well the directory stays, and `fs` refuses
  the pair by name. A second one is refused by the step itself, by the position of its
  word, before the ASH is asked anything: a second `--image`, an `--image` whose value
  holds a comma, and a second `--source-git`, `--image-archive`, `--image-layout` or
  `--archive`. ASH scans two or more images as a batch and writes each image's reports
  to a directory of its own, which the steps after the scan do not read, and click
  keeps the last value of a repeated clone, image archive, image layout or archive, so
  the others would be dropped without a word.
  tests/unit/test_reusable_workflow_scan_subject.py holds the rest of the routing.
* The step's list of options that take a value is the `ash` group's, `ash scan fs`'s
  and `ash scan workspace`'s: every option that is not a flag or a count, long and
  short spellings, each taking one word. `ash scan fs` takes two the group does not,
  `--archive` and `--cli-json-input`. The scan step refuses the second by name, so a
  document of parameters cannot come in through ash-args; it stays in the list so that
  the step that reads the effective mode skips its value, as click does. Every option
  the steps act on by name, this one among them, has its long spelling alone on the
  `ash` group, `ash scan fs` and `ash scan workspace`, so no short or second spelling
  comes in past a check by name, and no option there is spelled `-h`.
* Click does read a bare word after the options as a subcommand, and a word after a
  value-taking option as its value (a control on ASH's own CLI).
* An ASH that has the `fs` subject (3.9 and later) scans the checkout as the path of
  `ash scan fs`, so its log carries no deprecation line for the subject-less form;
  the step asks that ASH's `ash scan fs --help`, with color off, before it scans. An
  ASH whose help does not name `scan fs` (an older release that ash-version names), or
  that refuses the word, gets the command line it always got, and a help that cannot be
  read stops the step with status 70 before it scans. The help that routes a workspace
  is the `workspace` subject's own, asked with color off as well: the stand-in answers
  each probe with the help of the subject it names.
* The ash-args input's description says where the options go (`ash scan workspace FILE`
  for a workspace, `ash scan fs` with no directory for a clone, an image or an archive)
  and names the words the step refuses, and a BEHAVIOR CHANGE note right above the
  input says what changed for a caller.

What it does not cover
----------------------
ash-args is split by `read -r -a`, which reads its first line only; a second line is
dropped, not passed.

The engine is replaced by a recorder where a test runs `ash scan fs`: it is the
command's own parsing and refusals that are read, and nothing is scanned.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
import typer
import yaml

# Typer 0.27 vendors click as ``typer._click``, so the usage errors of ASH's commands
# are that copy's, not the ``click`` package's.
from typer._click.exceptions import UsageError

from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from tests.utils import github_actions as ga
from tests.utils.workflow_one_line import COMMAND_TEXT, write_helper

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "run-ash-security-scan.yml"


@functools.cache
def _workflow() -> dict:
    """The workflow file, parsed once for the module. Read only: the tests share it."""
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _steps() -> list[dict]:
    return _workflow()["jobs"]["ash"]["steps"]


def _run_ash_step() -> dict:
    steps = _steps()
    matches = [step for step in steps if step.get("name") == "Run ASH"]
    assert len(matches) == 1, f"expected one Run ASH step, found {len(matches)}"
    return matches[0]


#: What the step passes before ash-args, with the env values _run gives it.
_OWN_OPTIONS = [
    "--reinstall",
    "--from",
    "ash-source",
    "ash",
    "--source-dir",
    ".",
    "--output-dir",
    "out",
    "--no-progress",
    "--fail-on-findings",
    "--build-target",
    "ci",
    "--mode",
    "local",
]


#: What the step passes before ash-args to an ASH that has the `fs` subject.
_SUBJECT_OPTIONS = [
    "--reinstall",
    "--from",
    "ash-source",
    "ash",
    "scan",
    "fs",
    ".",
    "--output-dir",
    "out",
    "--no-progress",
    "--fail-on-findings",
    "--build-target",
    "ci",
    "--mode",
    "local",
]
#: The first lines `ash scan fs --help` prints, from an ASH with the subject and from
#: one without it (which prints its subject-less scan's help, as click reads --help
#: before it refuses `fs` as an extra argument). With NO_COLOR set, as the step asks, it
#: prints the first; in a terminal that takes color it puts the codes rich writes around
#: each part of the usage line, which fall between the words `scan` and `fs`.
SUBJECT_HELP = (
    "\n Usage: ash scan fs [OPTIONS] [PATH]\n\n"
    " Scan a directory for code, infrastructure, secrets, and dependency findings.\n"
)
SUBJECT_HELP_IN_COLOR = (
    "\n \x1b[33mUsage:\x1b[0m \x1b[1mash scan\x1b[0m \x1b[1mfs\x1b[0m [OPTIONS] [PATH]\n\n"
    " Scan a directory for code, infrastructure, secrets, and dependency findings.\n"
)
#: What `ash scan workspace --help` prints from an ASH that has the `workspace`
#: subject: plain with NO_COLOR set, as the step asks, and in a terminal that takes
#: color with the codes rich writes around each part of the usage line, which fall
#: between the words `scan` and `workspace`. The stand-in answers each probe with the
#: help of the subject it names, so the probe for `fs` never reads this text.
WORKSPACE_HELP = (
    "\n Usage: ash scan workspace [OPTIONS] FILE\n\n"
    " Scan each project of a workspace file.\n"
)
WORKSPACE_HELP_IN_COLOR = (
    "\n \x1b[33mUsage:\x1b[0m \x1b[1mash scan\x1b[0m \x1b[1mworkspace\x1b[0m"
    " [OPTIONS] FILE\n\n Scan each project of a workspace file.\n"
)
OLDER_HELP = (
    "\n Usage: ash scan [OPTIONS]\n\n"
    " Scan code, infrastructure, secrets, dependencies.\n"
)
#: What an ASH older than 3.9 prints when it refuses the extra word: a usage error. ASH
#: 3.8 exits 5 with it, as with every usage error, and an ASH before 3.8 exits 2.
OLDER_REFUSAL = (
    "Usage: ash scan [OPTIONS]\n"
    "Try 'ash scan --help' for help.\n\n"
    "Error: Got unexpected extra argument (fs)\n"
)

#: The values of the step's own inputs that `_run` leaves empty: the flags it adds from
#: `verbose` and `changed-files-only`, the config, and the betterleaks switch. The base
#: is not ASH's own default (`origin/main`), so a parse that read it back would show it
#: came from the command line.
_ALL_INPUTS = {
    "VERBOSE": "--verbose",
    "CHANGED_FILES_ONLY": "--changed-files-only",
    "BASE_REF": "origin/release",
    "ASH_CONFIG": "ash.yaml",
    "USE_BETTERLEAKS": "true",
}
#: What those inputs add: the first group right after the workflow's own options, in the
#: order the step writes them, and the three overrides of the betterleaks switch after
#: ash-args.
_INPUT_FLAGS = [
    "--config",
    "ash.yaml",
    "--verbose",
    "--changed-files-only",
    "--base-ref",
    "origin/release",
]
_BETTERLEAKS_OVERRIDES = [
    "ash_plugin_modules+=[automated_security_helper.plugin_modules.ash_betterleaks_plugins]",
    "scanners.betterleaks.enabled=true",
    "scanners.gitleaks.enabled=false",
]
_BETTERLEAKS_FLAGS = [
    word
    for override in _BETTERLEAKS_OVERRIDES
    for word in ("--config-overrides", override)
]


def _run(
    tmp_path: Path,
    ash_args: str,
    help_text: str = "",
    help_exit: int = 0,
    *,
    in_color: str | None = None,
    workspace_help: str = "",
    workspace_in_color: str | None = None,
    inputs: dict[str, str] | None = None,
):
    """Run the step's script with a uvx that records its argv; return (result, argv).

    A call ``--from SOURCE ash scan SUBJECT [--config FILE] --help`` is the step asking
    the ASH it installed about a subject. The stand-in answers with that subject's
    help: ``help_text`` for ``fs`` and ``workspace_help`` for ``workspace``, or
    ``in_color`` and ``workspace_in_color`` (the same texts unless given) when NO_COLOR
    is not set. It exits ``help_exit`` and adds the directory it was started in to
    ``uvx-help-cwd``, a line per probe. Any other call is the scan, whose argv is
    returned, a scan whose last word is ``--help`` among them. ``inputs`` gives the
    step's own inputs a value on top of the ones left empty (VERBOSE,
    CHANGED_FILES_ONLY, BASE_REF), as ASH_CONFIG and USE_BETTERLEAKS, which are not set
    at all otherwise.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "uvx-argv"
    for subject, plain, colored in (
        ("fs", help_text, in_color),
        ("workspace", workspace_help, workspace_in_color),
    ):
        (tmp_path / f"uvx-help-{subject}.txt").write_text(plain, encoding="utf-8")
        (tmp_path / f"uvx-help-{subject}-in-color.txt").write_text(
            plain if colored is None else colored, encoding="utf-8"
        )
    help_cwd = tmp_path / "uvx-help-cwd"
    uvx = bin_dir / "uvx"
    uvx.write_text(
        "#!/bin/sh\n"
        'subject=""\n'
        'if [ "$1" = --from ] && [ "$3" = ash ] && [ "$4" = scan ]; then\n'
        '  case "$#:$6:$8" in\n'
        '    6:--help:|8:--config:--help) subject="$5" ;;\n'
        "  esac\n"
        "fi\n"
        'if [ -n "${subject}" ]; then\n'
        f'  pwd >> "{help_cwd}"\n'
        '  if [ -n "${NO_COLOR:-}" ]; then\n'
        f'    cat "{tmp_path}/uvx-help-${{subject}}.txt"\n'
        "  else\n"
        f'    cat "{tmp_path}/uvx-help-${{subject}}-in-color.txt"\n'
        "  fi\n"
        f"  exit {help_exit}\n"
        "fi\n"
        f'printf "%s\\n" "$@" > "{calls}"\n',
        encoding="utf-8",
    )
    uvx.chmod(0o755)
    # The job's definer runs before this step does, into the same RUNNER_TEMP.
    runner_temp = tmp_path / "runner_temp"
    write_helper(_steps(), runner_temp)
    result = subprocess.run(
        [
            shutil.which("bash") or "bash",
            "-e",
            "-o",
            "pipefail",
            "-c",
            _run_ash_step()["run"],
        ],
        cwd=tmp_path,
        env={
            "PATH": os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]),
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(runner_temp),
            "ASH_UVX_SOURCE": "ash-source",
            "ASH_OUTPUT_DIR": "out",
            "ASH_MODE": "local",
            "ASH_ARGS": ash_args,
            "FAIL_ON_FINDINGS_PARAM": "--fail-on-findings",
            "VERBOSE": "",
            "CHANGED_FILES_ONLY": "",
            "BASE_REF": "",
            **(inputs or {}),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    argv = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else None
    return result, argv


posix_only = pytest.mark.skipif(
    os.name == "nt",
    reason="runs the step's bash script, which the workflow runs on Linux",
)


@pytest.fixture(autouse=True)
def _in_a_directory_of_its_own(tmp_path, monkeypatch):
    """Each test runs in a directory of its own: the command lines this tree's CLI
    parses here name relative paths (`.`, `out`, `sub`, `ash.yaml`), which would
    otherwise be read against the checkout pytest was started in."""
    monkeypatch.chdir(tmp_path)


def _assert_refused(result, argv) -> None:
    message = result.stdout + result.stderr
    assert result.returncode != 0, message
    assert argv is None, f"uvx ran with {argv}"
    commands = ga.workflow_command_lines(result.stdout, result.stderr)
    assert len(commands) == 1 and commands[0].startswith("::error::"), commands
    assert "ash-args" in commands[0], commands


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args",
    [
        "scan",
        "scan --mode local",
        "report",
        "not-an-option",
        "--verbose scan",
        "-v scan",
        "-vp report",
        "--exclude-scanners grype merge",
        "--progress mcp --verbose",
        "--phases scan report",
        "--output-dir=out report",
        "-cconfig inspect",
        "-",
        "--",
        "-- --verbose",
        "--verbose --",
        "--phases scan -- scan",
    ],
)
def test_a_bare_word_is_refused(tmp_path, ash_args):
    result, argv = _run(tmp_path, ash_args)
    _assert_refused(result, argv)


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args",
    ["--verbose scan" + COMMAND_TEXT, "--verbose -- scan" + COMMAND_TEXT],
    ids=["bare-word", "after-dashdash"],
)
def test_a_refused_word_cannot_add_a_workflow_command(tmp_path, ash_args):
    """The refusal names the word by its position; the word itself is not printed.

    Counted the way the runner reads lines: at CR as well as LF, and `##[` anywhere.
    """
    result, argv = _run(tmp_path, ash_args)

    _assert_refused(result, argv)
    (line,) = ga.workflow_command_lines(result.stdout, result.stderr)
    assert line.startswith("::error::ash-args word "), line


@pytest.mark.integration
@posix_only
def test_the_dashdash_refusal_says_what_click_does(tmp_path):
    """After `--` click reads the next word as the subcommand, the rest as its args."""
    result, argv = _run(tmp_path, "--verbose -- scan")
    _assert_refused(result, argv)
    message = result.stdout + result.stderr
    assert "the next word" in message and "every word" not in message, message


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args, position",
    [
        ("--config", 1),
        ("--verbose -c", 2),
        ("--exclude-scanners grype --phases", 3),
        # A cluster whose last letter takes a value.
        ("-vc", 1),
        ("--source-dir", 1),
        ("--verbose --source-dir", 2),
        # Nothing after the equals sign is no value either.
        ("--config=", 1),
        ("--verbose --workspace=", 2),
        ("--workspace services.code-workspace --workspace-config=", 3),
        ("--image=", 1),
    ],
)
def test_an_option_with_no_value_after_it_is_refused(tmp_path, ash_args, position):
    """Passed on, it would take the next option the step adds as its value.

    With use-betterleaks on that is `--config-overrides`, and ASH would refuse the word
    after it for the wrong reason. One with nothing after its equals sign gives the
    option an empty value, which ASH would take for one: a workspace scan reads an
    empty `--config=` as no config. The step refuses the option itself, by position as
    it refuses a bare word, before it runs anything.
    """
    result, argv = _run(tmp_path, ash_args)

    _assert_refused(result, argv)
    (command,) = ga.workflow_command_lines(result.stdout, result.stderr)
    assert command.startswith(f"::error::ash-args word {position} is "), command


def _ash_group():
    from automated_security_helper.cli.main import app

    return typer.main.get_command(app)


@pytest.mark.integration
@posix_only
def test_every_subcommand_after_a_flag_is_refused(tmp_path):
    for index, name in enumerate(sorted(_ash_group().commands)):
        run_dir = tmp_path / str(index)
        run_dir.mkdir()
        result, argv = _run(run_dir, f"--verbose {name}")
        _assert_refused(result, argv)


#: Option values that name a subcommand, which click reads as values.
_VALUES_NAMING_A_SUBCOMMAND = [
    "--phases scan --phases report --scanners detect-secrets",
    "--phases inspect",
    "--output-dir report",
    "--base-ref merge",
    "--config config",
    "-c config",
    "-vc config",
    "-f sarif --exclude-scanners scan",
    "-fsarif",
    "-u 1000 -g 1000",
    "--verbose --phases=report --phases convert",
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args",
    [
        "",
        "--exclude-scanners grype",
        "--mode=local --verbose",
        "--config .ash.yaml --exclude-scanners npm-audit",
        "--workspace services.code-workspace --workspace-config policy.yaml",
        *_VALUES_NAMING_A_SUBCOMMAND,
    ],
)
def test_options_reach_uvx_after_the_workflows_own(tmp_path, ash_args):
    result, argv = _run(tmp_path, ash_args)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _OWN_OPTIONS + ash_args.split(), argv


def _fs():
    """The `fs` subject of `ash scan`: the command the step's scan runs on ASH 3.9."""
    return _ash_group().commands["scan"].commands["fs"]


def _workspace():
    """The `workspace` subject of `ash scan`: the command the step's scan runs when
    ash-args names a workspace and the ASH has the subject."""
    return _ash_group().commands["scan"].commands["workspace"]


def _parse(ash_argv: list[str], *, strict: bool = True):
    """ASH's own CLI parsing a command line: (subcommand or None, params).

    Strict, as a run parses it: an option the group lacks, or a value its type refuses,
    raises. Not strict, it is click reading the grammar alone, which the tests of the
    step's reading of words use: they give it a word that is no valid value on purpose
    (``--mode --verbose``), to see that click takes it as the value all the same.
    """
    context = _ash_group().make_context(
        "ash", list(ash_argv), resilient_parsing=not strict
    )
    protected = getattr(context, "_protected_args", None)
    if protected is None:
        protected = context.protected_args
    rest = [*protected, *context.args]
    return (rest[0] if rest else None), context.params


def _parse_fs(after_fs: list[str]):
    """The parameters `ash scan fs` reads from the words after `fs`, strictly."""
    return _fs().make_context("fs", list(after_fs)).params


def _ash_words(argv: list[str]) -> list[str]:
    """What `ash` itself is given in the uvx call: the words after the command."""
    return argv[argv.index("ash") + 1 :]


def _runs_the_fs_subject(words: list[str]) -> bool:
    return words[:2] == ["scan", "fs"]


def _runs_the_workspace_subject(words: list[str]) -> bool:
    return words[:2] == ["scan", "workspace"]


def _hand_to_the_engine(after_name: list[str], monkeypatch, command=None) -> dict:
    """Run `ash scan fs`, or the subject *command*, on its words with the engine
    replaced by a recorder.

    Returns the keywords the engine is handed, or raises the usage error the command
    refuses with: an option it lacks, a value its type refuses, a directory named twice.
    Nothing is scanned: the command's own parsing and refusals are what is read.
    """
    from automated_security_helper.cli import scan_group

    handed: dict = {}

    def engine(*_args, **kwargs):
        handed.update(kwargs)

    monkeypatch.setattr(scan_group, "run_ash_scan_cli_command", engine)
    command = _fs() if command is None else command
    command.main(
        args=list(after_name),
        prog_name=f"ash scan {command.name}",
        standalone_mode=False,
    )
    return handed


def _what_the_scan_is_given(argv: list[str], monkeypatch) -> dict:
    """What the scan of a uvx call is given, by the spelling it runs: the keywords the
    engine is handed by `ash scan fs` or by `ash scan workspace`, or the parameters the
    `ash` group parses."""
    words = _ash_words(argv)
    if _runs_the_fs_subject(words):
        return _hand_to_the_engine(words[2:], monkeypatch)
    if _runs_the_workspace_subject(words):
        return _hand_to_the_engine(words[2:], monkeypatch, _workspace())
    subcommand, params = _parse(words)
    assert subcommand is None, f"click runs {subcommand!r} for {argv}"
    return params


@pytest.mark.unit
def test_the_parse_is_strict():
    """The control for every parse below: an option the command lacks and a value its
    type refuses fail the parse, where resilient parsing reads both as a pass.

    The root group prints a usage error and exits with the usage-error code; `ash scan
    fs` and `ash scan workspace` raise it, and `--baseline` is an option of `fs` that
    `workspace` lacks.
    """
    with pytest.raises(typer.Exit) as refused:
        _parse(["--no-such-option"])
    assert refused.value.exit_code == ASH_EXIT_USAGE_ERROR
    with pytest.raises(typer.Exit) as refused:
        _parse(["--phases", "not-a-phase"])
    assert refused.value.exit_code == ASH_EXIT_USAGE_ERROR
    with pytest.raises(UsageError, match="--no-such-option"):
        _parse_fs([".", "--no-such-option"])
    with pytest.raises(UsageError, match="not-a-phase"):
        _parse_fs([".", "--phases", "not-a-phase"])
    with pytest.raises(UsageError, match="--baseline"):
        _workspace().make_context("workspace", [_WORKSPACE, "--baseline", "b.json"])
    # What the grammar tests use on purpose: the same words, read without refusing.
    assert _parse(["--no-such-option"], strict=False)[0] is None


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("ash_args", _VALUES_NAMING_A_SUBCOMMAND)
def test_ash_runs_the_scan_with_the_workflows_options(tmp_path, ash_args):
    result, argv = _run(tmp_path, ash_args)
    assert result.returncode == 0, result.stdout + result.stderr

    subcommand, params = _parse(_ash_words(argv))

    assert subcommand is None, f"click runs {subcommand!r} for {argv}"
    assert params["fail_on_findings"] is True, params
    assert params["source_dir"] == ".", params
    assert params["build_target"] == "ci", params


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args", ["", "--exclude-scanners grype", *_VALUES_NAMING_A_SUBCOMMAND]
)
def test_an_ash_with_the_fs_subject_scans_the_checkout_as_its_path(
    tmp_path, monkeypatch, ash_args
):
    """ASH 3.9 and later print a deprecation line for the subject-less scan (bare
    `ash` with --source-dir), so an ASH whose help names `scan fs` is run as
    `ash scan fs .`, and its own CLI reads that as the fs scan of the checkout with
    the workflow's options. The help it is asked is the one a terminal that takes color
    would color, so this holds only when the step has color off or strips it."""
    monkeypatch.delenv("ASH_SOURCE_DIR", raising=False)
    result, argv = _run(
        tmp_path, ash_args, help_text=SUBJECT_HELP, in_color=SUBJECT_HELP_IN_COLOR
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _SUBJECT_OPTIONS + ash_args.split(), argv
    words = _ash_words(argv)
    assert _runs_the_fs_subject(words), words
    params = _parse_fs(words[2:])
    assert params["path"] == ".", params
    assert params["source_dir"] is None, params
    assert params["fail_on_findings"] is True, params
    assert params["build_target"] == "ci", params


@pytest.mark.integration
@posix_only
def test_the_help_is_asked_outside_the_checkout(tmp_path):
    """The step asks `ash scan fs --help` from RUNNER_TEMP, with no config of the
    scanned repository to read."""
    result, argv = _run(tmp_path, "", help_text=SUBJECT_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    asked_from = (tmp_path / "uvx-help-cwd").read_text(encoding="utf-8").splitlines()
    assert asked_from == [str(tmp_path / "runner_temp")], asked_from


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    ("help_text", "help_exit"),
    [(OLDER_HELP, 0), ("", 0), (OLDER_REFUSAL, 5), (OLDER_REFUSAL, 2)],
    ids=[
        "an-older-ash",
        "no-help",
        "an-ash-3.8-refuses-fs",
        "an-ash-before-3.8-refuses-fs",
    ],
)
def test_an_ash_without_the_fs_subject_gets_the_command_line_it_always_got(
    tmp_path, help_text, help_exit
):
    """ash-version can name an ASH older than 3.9, which has no `fs` subject; a help
    that does not name it, or the usage error that refuses the word, gives the
    spelling every ASH reads."""
    result, argv = _run(tmp_path, "--verbose", help_text=help_text, help_exit=help_exit)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _OWN_OPTIONS + ["--verbose"], argv


@pytest.mark.integration
@posix_only
def test_a_help_that_fails_never_picks_the_newer_spelling(tmp_path):
    """A help that cannot be read says nothing about the ASH, so the step stops before
    uvx scans, with status 70, which ASH never gives, one error that says the spelling
    could not be told, and the end of what the probe printed. It neither takes the
    newer spelling on a guess, which an ASH older than 3.9 would refuse, nor falls back
    to the older one, which would hide a probe that failed for another reason (uvx
    could not fetch the source, ASH crashed) behind a scan that runs."""
    result, argv = _run(tmp_path, "--verbose", help_text=SUBJECT_HELP, help_exit=1)

    assert result.returncode == 70, result.stdout + result.stderr
    assert argv is None, f"uvx scanned with {argv}"
    (command,) = ga.workflow_command_lines(result.stdout, result.stderr)
    assert command.startswith("::error::Could not tell whether the ASH"), command
    assert "has 'ash scan fs'" in command, command
    assert "Usage: ash scan fs" in result.stderr, result.stderr


_BOTH_SPELLINGS = pytest.mark.parametrize(
    ("help_text", "own"),
    [(OLDER_HELP, _OWN_OPTIONS), (SUBJECT_HELP, _SUBJECT_OPTIONS)],
    ids=["older", "fs"],
)


@pytest.mark.integration
@posix_only
@_BOTH_SPELLINGS
@pytest.mark.parametrize("ash_args", ["", "--exclude-scanners grype"])
def test_the_workflows_own_inputs_reach_ash_in_order_on_both_spellings(
    tmp_path, monkeypatch, help_text, own, ash_args
):
    """The inputs the other cases leave empty: the config, `verbose`, `changed-files-only`
    with its base, and the betterleaks switch. Each is passed where the step writes it,
    and each is read by `ash` and by `ash scan fs` as the option it is."""
    result, argv = _run(tmp_path, ash_args, help_text=help_text, inputs=_ALL_INPUTS)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == own + _INPUT_FLAGS + ash_args.split() + _BETTERLEAKS_FLAGS, argv
    given = _what_the_scan_is_given(argv, monkeypatch)
    assert given["config"] == "ash.yaml", given
    assert given["verbose"] is True, given
    assert given["changed_files_only"] is True, given
    assert given["base_ref"] == "origin/release", given
    assert list(given["config_overrides"]) == _BETTERLEAKS_OVERRIDES, given
    assert given["source_dir"] == ".", given
    assert given["fail_on_findings"] is True, given


#: What a caller can put in ash-args to name the directory scanned, with the directory
#: it names. The workflow names the checkout, `.`, when ash-args does not.
_DIRECTORY_IN_ASH_ARGS = [
    ("", "."),
    ("--source-dir .", "."),
    ("--source-dir sub", "sub"),
    ("--source-dir=sub", "sub"),
    ("--verbose --source-dir sub --exclude-scanners grype", "sub"),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("help_text", [OLDER_HELP, SUBJECT_HELP], ids=["older", "fs"])
@pytest.mark.parametrize(("ash_args", "directory"), _DIRECTORY_IN_ASH_ARGS)
def test_the_directory_a_caller_names_is_the_directory_scanned(
    tmp_path, monkeypatch, help_text, ash_args, directory
):
    """A --source-dir in ash-args names the directory the scan scans, as it always has:
    the step passed its own `--source-dir .` ahead of ash-args and click kept the last
    value. `ash scan fs` takes the directory as its PATH and refuses a --source-dir
    that names another one ("Name the directory once"), so on that spelling the
    directory has to be named once, by the step, whichever way the caller named it."""
    result, argv = _run(tmp_path, ash_args, help_text=help_text)

    assert result.returncode == 0, result.stdout + result.stderr
    assert _what_the_scan_is_given(argv, monkeypatch)["source_dir"] == directory, argv


_WORKSPACE = "services.code-workspace"
_CLONE = "https://example.invalid/repo.git"


@pytest.mark.integration
@posix_only
@_BOTH_SPELLINGS
def test_a_workspace_in_ash_args_is_refused_or_handed_on_never_dropped(
    tmp_path, monkeypatch, help_text, own
):
    """--workspace is an option that takes a value, so it reaches uvx as the caller typed
    it. A scan of the checkout is not a scan of a workspace: `ash` refuses the pair
    (--workspace and --source-dir are exclusive) once the engine has it, and `ash scan
    fs`, which has no such option, refuses it by name. It is not left out of the scan.
    The ASH here has no `workspace` subject (its help names `scan fs` and no other), so
    the step leaves the option as typed; the tests below are for an ASH that has it."""
    result, argv = _run(tmp_path, f"--workspace {_WORKSPACE}", help_text=help_text)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == own + ["--workspace", _WORKSPACE], argv
    if own == _OWN_OPTIONS:
        # The `ash` group, which an older ASH runs the scan with, has --workspace and
        # hands it on to the engine, which refuses it beside --source-dir.
        assert _what_the_scan_is_given(argv, monkeypatch)["workspace"] == _WORKSPACE
    else:
        # `ash scan fs` has no --workspace, and refuses it by name.
        with pytest.raises(UsageError, match="--workspace"):
            _what_the_scan_is_given(argv, monkeypatch)


#: What the step passes before ash-args to an ASH that has the `workspace` subject, for
#: a workspace named in ash-args: the file comes right after the subject's name.
_WORKSPACE_OPTIONS = [
    "--reinstall",
    "--from",
    "ash-source",
    "ash",
    "scan",
    "workspace",
    _WORKSPACE,
    "--output-dir",
    "out",
    "--no-progress",
    "--fail-on-findings",
    "--build-target",
    "ci",
    "--mode",
    "local",
]


@pytest.mark.integration
@posix_only
def test_a_workspace_in_ash_args_goes_to_the_workspace_subject_of_an_ash_with_it(
    tmp_path, monkeypatch
):
    """The strict reading of the test above, for an ASH whose help names the subject:
    the workspace is scanned, not refused and not dropped. The step runs `ash scan
    workspace FILE` with its own options, and this tree's CLI reads that command line
    strictly (an option the subject lacks, or a value its type refuses, fails here), as
    the scan of that workspace with its policy file, behind the workflow's findings
    gate. Each probe is answered with the help of the subject it names, in color unless
    NO_COLOR is set, so the route comes from the `workspace` subject's own help, read
    with color off."""
    result, argv = _run(
        tmp_path,
        f"--workspace {_WORKSPACE} --workspace-config policy.yaml",
        help_text=SUBJECT_HELP,
        in_color=SUBJECT_HELP_IN_COLOR,
        workspace_help=WORKSPACE_HELP,
        workspace_in_color=WORKSPACE_HELP_IN_COLOR,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _WORKSPACE_OPTIONS + ["--workspace-config", "policy.yaml"], argv
    # Both probes, for `fs` and then for the subject, are asked from RUNNER_TEMP.
    runner_temp = str(tmp_path / "runner_temp")
    asked_from = (tmp_path / "uvx-help-cwd").read_text(encoding="utf-8").splitlines()
    assert asked_from == [runner_temp, runner_temp], asked_from
    given = _what_the_scan_is_given(argv, monkeypatch)
    assert given["workspace"] == _WORKSPACE, given
    assert given["workspace_config"] == "policy.yaml", given
    assert given["fail_on_findings"] is True, given


#: The step's own inputs as `_ALL_INPUTS` sets them, but for changed-files-only and its
#: base: the step refuses changed-files-only beside a workspace.
_WORKSPACE_INPUTS = {
    name: value
    for name, value in _ALL_INPUTS.items()
    if name not in ("CHANGED_FILES_ONLY", "BASE_REF")
}


@pytest.mark.integration
@posix_only
def test_the_workflows_own_inputs_reach_the_workspace_subject_as_options_it_takes(
    tmp_path, monkeypatch
):
    """The routed workspace scan with the step's own inputs set: `verbose`, which is on
    by default, the config and the betterleaks switch. This tree's `ash scan workspace`
    reads that command line strictly, so a caller who leaves the inputs at their
    defaults gets a workspace scan the subject accepts."""
    result, argv = _run(
        tmp_path,
        f"--workspace {_WORKSPACE}",
        help_text=SUBJECT_HELP,
        in_color=SUBJECT_HELP_IN_COLOR,
        workspace_help=WORKSPACE_HELP,
        workspace_in_color=WORKSPACE_HELP_IN_COLOR,
        inputs=_WORKSPACE_INPUTS,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == [
        *_WORKSPACE_OPTIONS,
        "--config",
        "ash.yaml",
        "--verbose",
        *_BETTERLEAKS_FLAGS,
    ], argv
    given = _what_the_scan_is_given(argv, monkeypatch)
    assert given["workspace"] == _WORKSPACE, given
    assert given["config"] == "ash.yaml", given
    assert given["verbose"] is True, given
    assert list(given["config_overrides"]) == _BETTERLEAKS_OVERRIDES, given
    assert given["fail_on_findings"] is True, given


def _fs_options_for(directory: str | None) -> list[str]:
    """What the step passes before ash-args to an ASH that has the `fs` subject, for
    the directory *directory*, or with none: a clone or an image is scanned in place of
    a directory, and `fs` refuses one beside it."""
    where = [] if directory is None else [directory]
    return [*_SUBJECT_OPTIONS[:6], *where, *_SUBJECT_OPTIONS[7:]]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    ("ash_args", "position", "said"),
    [
        pytest.param(
            f"--source-dir sub --workspace {_WORKSPACE}",
            3,
            "--workspace, named beside --source-dir",
            id="a-directory-and-a-workspace",
        ),
        pytest.param(
            f"--workspace {_WORKSPACE} --workspace other.code-workspace",
            3,
            "--workspace for the second time",
            id="two-workspaces",
        ),
        pytest.param(
            "--workspace-config policy.yaml",
            1,
            "--workspace-config with no --workspace",
            id="a-policy-file-and-no-workspace",
        ),
    ],
)
def test_a_workspace_no_scan_takes_is_refused_by_position_before_the_ash_is_asked(
    tmp_path, ash_args, position, said
):
    """No scan takes these. `ash scan fs` has neither --workspace nor
    --workspace-config, the spelling an ASH older than 3.9 gets carries the step's own
    --source-dir, which that ASH refuses beside a workspace, and a policy file belongs
    to a workspace scan. Left to ASH, each would end the step after the help was asked
    and the scan installed, so the step refuses the word itself, by position as it
    refuses a bare word, before it asks the ASH anything."""
    result, argv = _run(
        tmp_path, ash_args, help_text=SUBJECT_HELP, workspace_help=WORKSPACE_HELP
    )

    _assert_refused(result, argv)
    (command,) = ga.workflow_command_lines(result.stdout, result.stderr)
    assert command.startswith(f"::error::ash-args word {position} is --workspace"), (
        command
    )
    assert said in command, command
    # The stand-in writes where it was started whenever it is asked for a help.
    assert not (tmp_path / "uvx-help-cwd").exists()


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    ("ash_args", "position", "said", "why"),
    [
        pytest.param(
            "--image alpine:3.20 --image debian:12",
            3,
            "--image for the second time",
            "so scan one image per job",
            id="two-images",
        ),
        pytest.param(
            "--image alpine:3.20,debian:12",
            1,
            "--image with a comma in its value",
            "so scan one image per job",
            id="an-image-list",
        ),
        pytest.param(
            f"--source-git {_CLONE} --source-git https://example.invalid/other.git",
            3,
            "--source-git for the second time",
            "A scan takes one clone, so name it once.",
            id="two-clones",
        ),
        pytest.param(
            "--image-archive images/app.tar --image-archive=images/other.tar",
            3,
            "--image-archive for the second time",
            "A scan takes one image archive, so name it once.",
            id="two-archives",
        ),
        pytest.param(
            "--image-layout=images/app-layout --image-layout images/other-layout",
            2,
            "--image-layout for the second time",
            "A scan takes one image layout, so name it once.",
            id="two-layouts",
        ),
    ],
)
def test_a_second_image_or_clone_is_refused_by_position_before_the_ash_is_asked(
    tmp_path, ash_args, position, said, why
):
    """ASH scans two or more images as a batch, a repeated `--image` and a comma list
    alike, and writes each image's reports to a directory of its own, which the
    summary and artifact steps after the scan do not read: the scan would run and the
    job would then fail with no report collected. `--source-git`, `--image-archive`
    and `--image-layout` take one value each, and click keeps the last of a repeat, so
    the others would be dropped without a word. The step refuses each, by the position
    of the word, before it asks the ASH anything."""
    result, argv = _run(
        tmp_path, ash_args, help_text=SUBJECT_HELP, workspace_help=WORKSPACE_HELP
    )

    _assert_refused(result, argv)
    (command,) = ga.workflow_command_lines(result.stdout, result.stderr)
    assert command.startswith(f"::error::ash-args word {position} is {said}"), command
    assert why in command, command
    # The stand-in writes where it was started whenever it is asked for a help.
    assert not (tmp_path / "uvx-help-cwd").exists()


@pytest.mark.integration
@posix_only
def test_a_workspace_named_beside_a_clone_is_left_for_fs_to_refuse(
    tmp_path, monkeypatch
):
    """No scan has a clone and a workspace, so the step does not take the workspace for
    the subject of an ASH that has it: the words stay as typed on `ash scan fs`, which
    has no workspace option and refuses it by name. The clone takes the directory's
    place, so `fs` is given none. Nothing is dropped, and nothing scans one of the two
    in place of both."""
    ash_args = f"--workspace {_WORKSPACE} --source-git {_CLONE}"

    result, argv = _run(
        tmp_path, ash_args, help_text=SUBJECT_HELP, workspace_help=WORKSPACE_HELP
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _fs_options_for(None) + ash_args.split(), argv
    with pytest.raises(UsageError, match="--workspace"):
        _what_the_scan_is_given(argv, monkeypatch)


@pytest.mark.integration
@posix_only
def test_a_source_git_in_ash_args_reaches_the_older_spelling_as_typed(
    tmp_path, monkeypatch
):
    result, argv = _run(tmp_path, f"--source-git {_CLONE}", help_text=OLDER_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _OWN_OPTIONS + ["--source-git", _CLONE], argv
    assert _what_the_scan_is_given(argv, monkeypatch)["source_git"] == _CLONE


def _listed(value):
    """*value* as a list when the CLI hands it over as a list or a tuple."""
    return list(value) if isinstance(value, (list, tuple)) else value


#: What a caller can put in ash-args to have a clone or an image scanned in place of the
#: checkout, with what this tree's `ash scan fs` hands the engine for it.
_CLONE_OR_IMAGE = [
    pytest.param(f"--source-git {_CLONE}", {"source_git": _CLONE}, id="clone"),
    pytest.param("--image alpine:3.20", {"image": ["alpine:3.20"]}, id="image"),
    pytest.param(
        "--image-archive images/app.tar",
        {"image_archive": "images/app.tar"},
        id="image-archive",
    ),
    pytest.param(
        "--image-layout images/app-layout",
        {"image_layout": "images/app-layout"},
        id="image-layout",
    ),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(("ash_args", "handed"), _CLONE_OR_IMAGE)
def test_a_clone_or_an_image_in_ash_args_is_what_fs_scans_with_no_directory(
    tmp_path, monkeypatch, ash_args, handed
):
    """The clone or the image is what `ash scan fs` scans in place of a directory, and
    `fs` refuses a PATH beside it, so the step gives it none: this tree's CLI reads the
    command line as that scan, behind the workflow's findings gate. A step that named
    the checkout as well made every such scan end with a usage error before anything
    was cloned or scanned."""
    result, argv = _run(tmp_path, ash_args, help_text=SUBJECT_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _fs_options_for(None) + ash_args.split(), argv
    given = _what_the_scan_is_given(argv, monkeypatch)
    for name, value in handed.items():
        assert _listed(given[name]) == value, given
    assert given["fail_on_findings"] is True, given


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    ("ash_args", "option"),
    [
        pytest.param(f"--source-git {_CLONE}", "--source-git", id="clone"),
        pytest.param("--image alpine:3.20", "--image", id="image"),
    ],
)
def test_a_directory_named_beside_a_clone_or_an_image_is_refused_by_fs(
    tmp_path, monkeypatch, ash_args, option
):
    """A --source-dir in ash-args keeps the directory on `fs`, which refuses it beside a
    clone or an image and names the option: the step does not choose between the two,
    since dropping either would scan something the caller did not mean."""
    result, argv = _run(
        tmp_path, f"--source-dir sub {ash_args}", help_text=SUBJECT_HELP
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _fs_options_for("sub") + ash_args.split(), argv
    with pytest.raises(UsageError, match=option):
        _what_the_scan_is_given(argv, monkeypatch)


def _value_option_lists() -> dict[str, set[str]]:
    """Each step's ASH_VALUE_OPTIONS, by step name.

    Run ASH reads ash-args with it, and the changed-files-only base step reads it to
    find the mode the scan runs in; each step has its own copy.
    """
    steps = _steps()
    lists = {}
    for step in steps:
        found = re.findall(
            r'^\s*ASH_VALUE_OPTIONS="([^"]*)"$',
            str(step.get("run") or ""),
            re.MULTILINE,
        )
        assert len(found) <= 1, (step.get("name"), found)
        if found:
            lists[step.get("name")] = set(found[0].split())
    return lists


def _value_options_in_the_step() -> set[str]:
    lists = _value_option_lists()
    assert set(lists) == {"Run ASH", "Resolve the base for changed-files-only"}, lists
    (first, second) = lists.values()
    assert first == second, "the two steps' option lists differ"
    return first


def _options_of(command) -> list:
    return [p for p in command.params if p.param_type_name == "option"]


def _takes_a_value(command) -> set[str]:
    """Every spelling of the options of ``command`` that is not a flag or a count."""
    return {
        spelling
        for option in _options_of(command)
        if not option.is_flag and not option.count
        for spelling in option.opts
    }


@pytest.mark.unit
def test_the_options_that_take_a_value_are_those_of_the_ash_group_and_its_subjects():
    """The step reads the options of the `ash` group, which an ASH older than 3.9 runs
    the scan with, of `ash scan fs`, which an ASH with the subject runs it with, and of
    `ash scan workspace`, which runs it when ash-args names a workspace. The list holds
    neither fewer nor more: an option it lacks has its value read as a bare word and
    refused, and one it holds that no command takes would skip a word every command
    reads.

    `--cli-json-input` is in it, though the scan step refuses that option by name: the
    document it names would carry past the step's word-by-word checks what the words do
    not show. The step that reads the effective mode reads the same list, and skips the
    word after the option, its value, as click does."""
    assert _value_options_in_the_step() == (
        _takes_a_value(_ash_group())
        | _takes_a_value(_fs())
        | _takes_a_value(_workspace())
    )
    # The step skips exactly one word after each, as click does for nargs 1; that the
    # word is skipped even when it starts with a dash is the next test's.
    assert all(option.nargs == 1 for option in _options_of(_ash_group()))
    assert all(option.nargs == 1 for option in _options_of(_fs()))
    assert all(option.nargs == 1 for option in _options_of(_workspace()))


#: The options the scan steps act on by name. The Run ASH step refuses
#: `--cli-json-input`, `--help` and `--version`, refuses a second clone, image or
#: archive and a workspace no scan takes, and moves the directory and the workspace to
#: where the scan takes them; the step that resolves the base for changed-files-only
#: reads `--mode`. `--help` is click's own option, which every command has.
_OPTIONS_THE_STEPS_NAME = (
    "--archive",
    "--cli-json-input",
    "--help",
    "--image",
    "--image-archive",
    "--image-layout",
    "--mode",
    "--source-dir",
    "--source-git",
    "--version",
    "--workspace",
    "--workspace-config",
)


def _commands_with_their_contexts() -> list:
    """The `ash` group, `ash scan fs` and `ash scan workspace`, each with a context
    made under its parents', as a run makes it, so what a command inherits from them,
    such as the names of its help option, is read as a run reads it."""
    ash = _ash_group()
    root = ash.make_context("ash", [], resilient_parsing=True)
    scan = ash.commands["scan"]
    under = scan.make_context("scan", [], parent=root, resilient_parsing=True)
    found = [(ash, root)]
    for name in ("fs", "workspace"):
        command = scan.commands[name]
        context = command.make_context(name, [], parent=under, resilient_parsing=True)
        found.append((command, context))
    return found


@pytest.mark.unit
def test_the_options_the_steps_name_have_their_long_spelling_only():
    """The steps match each of these options by its long spelling, as a word or before
    `=`. A short spelling would come in inside a cluster of short options (`-vX
    params.json`), which the steps read letter by letter and pass on, and a second long
    one would come in under its own name, so either needs a check of its own, and this
    test fails first. Each is read on the `ash` group, `ash scan fs` and `ash scan
    workspace`, the help option included, and no option there is spelled `-h`: the
    step refuses `-h` as a word, which would refuse an option that had that
    spelling."""
    found = set()
    for command, context in _commands_with_their_contexts():
        for param in command.get_params(context):
            spellings = [*param.opts, *param.secondary_opts]
            assert "-h" not in spellings, (command.name, spellings)
            named = [s for s in spellings if s in _OPTIONS_THE_STEPS_NAME]
            if named:
                found.update(named)
                assert spellings == named[:1], (command.name, spellings)
    assert found == set(_OPTIONS_THE_STEPS_NAME), found


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("option", ["--archive"])
def test_an_option_only_the_fs_subject_takes_keeps_its_value_in_ash_args(
    tmp_path, option
):
    """`--archive` is one of the two options `ash scan fs` takes and the `ash` group
    does not. It is in the step's list, so the word after it is its value and is passed
    on to `fs`, not refused as a bare word, as the word after any other option is.
    The archive takes the place of the directory, so `fs` is given none. The other,
    `--cli-json-input`, is refused by name (the next test)."""
    result, argv = _run(tmp_path, f"{option} source.zip", help_text=SUBJECT_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _fs_options_for(None) + [option, "source.zip"], argv


#: --cli-json-input in ash-args, written either way and after other words, with the
#: position of the word that names it.
_DOCUMENT_OPTION_IN_ASH_ARGS = [
    ("--cli-json-input params.json", 1),
    ("--cli-json-input=params.json", 1),
    ("--exclude-scanners grype --cli-json-input params.json", 3),
    ("--verbose --cli-json-input=params.json", 2),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("help_text", [OLDER_HELP, SUBJECT_HELP], ids=["older", "fs"])
@pytest.mark.parametrize(("ash_args", "position"), _DOCUMENT_OPTION_IN_ASH_ARGS)
def test_a_document_of_parameters_in_ash_args_is_refused_by_name(
    tmp_path, help_text, ash_args, position
):
    """`--cli-json-input FILE` hands `ash scan fs` a JSON document of parameters, which
    the step does not read. The step checks ash-args word by word: the changed-files-only
    check reads `--mode` among the words, and the directory and the subject are taken
    from them. A mode, a directory or a workspace set inside the document would reach
    ASH past each of those checks, so the step refuses the option by name, in both
    forms, on either spelling of the scan, and starts no scan. The refusal names the
    word by its position, as the others do, and says why; the value is the caller's and
    is not printed."""
    result, argv = _run(tmp_path, ash_args, help_text=help_text)

    assert result.returncode == 1, result.stdout + result.stderr
    _assert_refused(result, argv)
    output = result.stdout + result.stderr
    (command,) = ga.workflow_command_lines(result.stdout, result.stderr)
    assert command.startswith(f"::error::ash-args word {position} "), command
    assert "--cli-json-input" in command, command
    assert "a document of parameters" in command, command
    assert "word by word" in command, command
    assert "params.json" not in output, output


@pytest.mark.integration
@posix_only
def test_a_value_spelled_like_the_document_option_is_that_value(tmp_path):
    """The control of the refusal above: the word after an option that takes a value is
    that value, as click reads it, so `--config --cli-json-input` names a config file
    and no document. The step refuses the option, not its spelling."""
    result, argv = _run(tmp_path, "--config --cli-json-input", help_text=SUBJECT_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _SUBJECT_OPTIONS + ["--config", "--cli-json-input"], argv


#: --help, --version and -h in ash-args, alone and after an option or a value, with the
#: position of the word that names one.
_HELP_OR_VERSION_IN_ASH_ARGS = [
    ("--help", 1),
    ("--version", 1),
    ("-h", 1),
    ("--verbose --help", 2),
    ("--exclude-scanners grype --version", 3),
]


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(("ash_args", "position"), _HELP_OR_VERSION_IN_ASH_ARGS)
def test_a_help_or_a_version_in_ash_args_is_refused_by_position(
    tmp_path, ash_args, position
):
    """ASH answers `--help` with its help and `--version` with its version and exits 0
    before it scans, so a scan given either passed the step with nothing scanned,
    findings gate and all. `-h` is no option of ASH, which refused it only once the
    step had asked its help and installed it. The step refuses all three by the
    position of the word, as it refuses a bare word, before it asks the ASH anything;
    the stand-in takes a scan whose last word is `--help` for the scan it is, so a
    scan that got the word would be seen."""
    result, argv = _run(tmp_path, ash_args, help_text=SUBJECT_HELP)

    _assert_refused(result, argv)
    (command,) = ga.workflow_command_lines(result.stdout, result.stderr)
    word = ash_args.split()[position - 1]
    assert command.startswith(f"::error::ash-args word {position} is {word},"), command
    # The stand-in writes where it was started whenever it is asked for a help.
    assert not (tmp_path / "uvx-help-cwd").exists()


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize(
    "ash_args", ["--config --help", "-c -h", "--base-ref --version"]
)
def test_a_value_spelled_like_a_help_or_a_version_is_that_value(tmp_path, ash_args):
    """The control of the refusal above: the word after an option that takes a value is
    that value, as click reads it, so `--config --help` names a config file and asks
    for no help. The step refuses the word only where click would read it as an
    option."""
    result, argv = _run(tmp_path, ash_args, help_text=SUBJECT_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _SUBJECT_OPTIONS + ash_args.split(), argv


@pytest.mark.unit
def test_the_ash_args_input_says_what_makes_the_step_fail():
    """A caller reads the input's description before writing ash-args, so it says where
    the options go (`ash scan workspace FILE` for a workspace, `ash scan fs` with no
    directory for a clone, an image or an archive) and names the words the step
    refuses: one that is no option or value, `--`, a document of parameters in either
    spelling, a help or a version, an option that takes a value and has none, a second
    workspace, and a workspace, a clone, an image or an archive while
    changed-files-only is on."""
    workflow = _workflow()
    # PyYAML reads the key `on` as a Boolean.
    description = workflow[True]["workflow_call"]["inputs"]["ash-args"]["description"]
    text = " ".join(description.split())

    assert "fails on any other word" in text, text
    assert "or on --," in text, text
    assert "--cli-json-input in either spelling" in text, text
    assert "--help, --version or -h" in text, text
    assert "an option that takes a value and has none" in text, text
    assert "ash scan workspace FILE" in text, text
    assert "ash scan fs with no directory" in text, text
    assert "a second --workspace" in text, text
    assert "while changed-files-only is on" in text, text


@pytest.mark.unit
def test_the_ash_args_input_has_a_behavior_change_note_above_it():
    """What ash-args does changed for a caller: where its options go, and which words
    end the job. The workflow flags such a change with a BEHAVIOR CHANGE comment right
    above the input, as it does for its other inputs, and the note names the refusals
    of a document of parameters and of a help or a version, and the routing to `ash scan
    workspace`."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    above = []
    for line in reversed(lines[: lines.index("      ash-args:")]):
        if not line.lstrip().startswith("#"):
            break
        above.insert(0, line.strip())

    assert above, "no comment above the ash-args input"
    assert above[0] == (
        "# BEHAVIOR CHANGE -- read this before upgrading if you call this workflow."
    ), above[0]
    note = " ".join(above)
    assert "--cli-json-input" in note, note
    assert "--help, --version and -h" in note, note
    assert "ash scan workspace" in note, note


@pytest.mark.integration
@posix_only
def test_an_archive_in_ash_args_is_what_fs_scans_with_no_directory(
    tmp_path, monkeypatch
):
    """`ash scan fs --archive FILE` scans the zip in place of a directory, and refuses a
    PATH beside it, so the step gives `fs` no directory for an archive, as it gives none
    for a clone or an image. This tree's CLI reads the command line, extracts the zip
    and hands the engine the extracted tree as the directory, behind the workflow's
    findings gate."""
    with zipfile.ZipFile(tmp_path / "source.zip", "w") as archive:
        archive.writestr("app.py", "print('scanned')\n")

    result, argv = _run(tmp_path, "--archive source.zip", help_text=SUBJECT_HELP)

    assert result.returncode == 0, result.stdout + result.stderr
    assert argv == _fs_options_for(None) + ["--archive", "source.zip"], argv
    given = _what_the_scan_is_given(argv, monkeypatch)
    assert "ash-source-archive-" in given["source_dir"], given
    assert given["output_dir"] == "out", given
    assert given["fail_on_findings"] is True, given


def _value_spellings() -> list[str]:
    return sorted(_takes_a_value(_ash_group()))


@pytest.mark.integration
@posix_only
@pytest.mark.parametrize("spelling", _value_spellings())
def test_a_value_option_takes_the_next_word_even_with_a_dash(tmp_path, spelling):
    """Both readings take `--phases` after a value option as its value, not an option.

    So the `scan` after it is bare: click runs it as a subcommand, and the step must
    refuse it. An option whose value were optional would stop at the dash in click
    (and the step would let `scan` through as `--phases`'s value); this measures it.
    """
    subcommand, params = _parse([spelling, "--verbose"], strict=False)
    assert subcommand is None and params["verbose"] is False, (spelling, params)
    assert _parse([spelling, "--phases", "scan"], strict=False)[0] == "scan", spelling

    result, argv = _run(tmp_path, f"{spelling} --phases scan")
    _assert_refused(result, argv)


@pytest.mark.unit
def test_the_config_option_takes_a_dash_word_as_its_value():
    """The row measured by hand: --config's value is '--verbose', and verbose is off."""
    subcommand, params = _parse(["--config", "--verbose"], strict=False)
    assert subcommand is None
    assert params["config"] == "--verbose" and params["verbose"] is False, params


@pytest.mark.unit
@pytest.mark.parametrize("command", ["ash", "fs", "workspace"])
def test_every_short_option_is_one_letter(command):
    """The step reads a single-dash word letter by letter; click tries it whole first.

    click's parser matches a word such as `-dc` against the option names before it
    splits it into `-d` and `-c`, so a two-letter short option `-dc` would be taken
    whole, while the step would read `-c` and skip the next word as its value: a
    subcommand there would run. Every single-dash spelling must be one letter for
    the two readings to agree, on the `ash` group, on `ash scan fs`, which the step's
    scan runs on an ASH that has the subject, and on `ash scan workspace`, which it
    runs when ash-args names a workspace.
    """
    command_of = {"ash": _ash_group, "fs": _fs, "workspace": _workspace}
    spellings = [
        spelling
        for option in _options_of(command_of[command]())
        for spelling in [*option.opts, *option.secondary_opts]
        if not spelling.startswith("--")
    ]

    assert spellings, f"{command} has no short options to check"
    longer = sorted(spelling for spelling in spellings if len(spelling) != 2)
    assert not longer, f"short options longer than one letter: {longer}"


@pytest.mark.unit
@pytest.mark.parametrize(
    "argv, subcommand",
    [
        (["--source-dir", ".", "--fail-on-findings", "scan"], "scan"),
        (["--fail-on-findings", "--verbose", "report"], "report"),
        (["--fail-on-findings", "--exclude-scanners", "grype", "merge"], "merge"),
        (["--fail-on-findings", "--exclude-scanners", "grype"], None),
        (["--fail-on-findings", "--phases", "scan"], None),
        (["--fail-on-findings", "-vc", "config"], None),
        (["--fail-on-findings", "--", "--verbose"], "--verbose"),
    ],
)
def test_click_reads_bare_words_as_subcommands_and_values_as_values(argv, subcommand):
    """Control on ASH's own CLI: the premise of the step's reading."""
    assert _parse(argv, strict=False)[0] == subcommand
