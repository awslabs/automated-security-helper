# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The 3.9 contract for every command spelling that moved, and the hints that name one.

ASH 3.9 moves the directory scan under ``ash scan fs``, the scan of a workspace file
under ``ash scan workspace``, the commands that read saved results under ``ash
results`` and the image build under ``ash container build``. Each old spelling keeps
working through 3.x:

* it prints exactly one deprecation line, on stderr and never on stdout, that names
  the spelling replacing it and the 4.0 removal;
* its stdout and its exit code are those of the new spelling;
* the new spelling prints no deprecation line.

ASH 4.0 removes the old spellings. The first half of this file is the record that
removal starts from: each row there becomes a refusal row in 4.0. The rows were green
when written, since they pin behavior the scan group, results group and container
group already deliver, except the two that name the directory in a --cli-json-input
document: ``ash scan fs`` printed no line for a document's ``source_dir`` key until
those two rows were added.

The second half pins the hints ASH prints, its help text and the markdown it ships in
the package: each one names the spelling that does not warn, so following a hint never
leads to a deprecation line, and a scan it names runs. Each of those rows failed before
the hint moved, except the rows that run the scan a refused root option is sent to:
they cover every option of the root, and only those for a deprecated or a workspace
option, or for one the scan refuses without another beside it, failed. The markdown
check also refuses a top-level ``ash diff`` or ``ash trend``: both live under ``ash
results`` and never had a top-level spelling, so the CLI answers those words with a
usage error.

Every scan row of the first half passes ``--shard-index 3`` without ``--shard-count``,
which the engine refuses with the usage-error code right after the deprecation line
would print, so no row scans anything; the rows that run the scan a refusal names reach
a stand-in for the scan that records its arguments, and so does the image build's scan,
so no image is built.
"""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Iterator, List
from unittest.mock import MagicMock, patch

import pytest
import typer.main
from pydantic import BaseModel
from typer.testing import CliRunner

import automated_security_helper
from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

#: Fails at once in the engine: a shard index needs a shard count.
FAILS_FAST = ["--shard-index", "3"]

#: The two prefixes a deprecation line starts with: the scan spellings print
#: ``Deprecated: ...``, the moved top-level commands ``DeprecationWarning: ...``.
DEPRECATION_PREFIXES = ("Deprecated:", "DeprecationWarning:")


def _invoke(args: List[str]):
    return CliRunner().invoke(app, args, prog_name="ash")


def _deprecation_lines(text: str) -> List[str]:
    return [line for line in text.splitlines() if line.startswith(DEPRECATION_PREFIXES)]


def _one_line(text: str) -> str:
    return " ".join(text.split())


@dataclass(frozen=True)
class Spelling:
    """An old spelling, the spelling that replaces it, and what the line must name."""

    legacy: Callable[[Path], List[str]]
    noun: Callable[[Path], List[str]]
    names: str
    #: What the stdout of a row that prints must hold, so that row compares text.
    prints: str = ""


def _results_argv(verb: str) -> Callable[[Path], List[str]]:
    """A cheap invocation of *verb* that needs no saved results.

    Each one fails the same way under either spelling (a missing input, or a bare
    group), so the exit code and the command's own output can be compared.
    """

    def build(tmp_path: Path) -> List[str]:
        return {
            "report": [verb, "--output-dir", str(tmp_path / "no-such-output")],
            "merge": [verb, "--results", str(tmp_path / "no-such-shard")],
            "inspect": [verb],
        }[verb]

    return build


def _missing_workspace_file(tmp_path: Path) -> str:
    """A workspace file that is not there, which every spelling refuses at once with the
    workspace error code, so no row plans or scans anything."""
    return str(tmp_path / "gone.code-workspace")


def _document_naming_the_directory(key: str) -> Callable[[Path], List[str]]:
    """``ash scan fs`` handed the directory by the *key* of a --cli-json-input document.

    A document key is a parameter's name or one of its long flags, so ``source_dir``
    and ``--source-dir`` both set the deprecated option.
    """

    def build(tmp_path: Path) -> List[str]:
        document = tmp_path / "scan.json"
        document.write_text(json.dumps({key: "src"}), encoding="utf-8")
        return ["scan", "fs", "--cli-json-input", str(document), *FAILS_FAST]

    return build


SPELLINGS = {
    "bare-ash": Spelling(
        legacy=lambda _: [*FAILS_FAST],
        noun=lambda _: ["scan", "fs", *FAILS_FAST],
        names="ash scan fs",
    ),
    "scan-without-subject": Spelling(
        legacy=lambda _: ["scan", *FAILS_FAST],
        noun=lambda _: ["scan", "fs", *FAILS_FAST],
        names="ash scan fs",
    ),
    "source-dir-on-fs": Spelling(
        legacy=lambda _: ["scan", "fs", "--source-dir", "src", *FAILS_FAST],
        noun=lambda _: ["scan", "fs", "src", *FAILS_FAST],
        names="ash scan fs",
    ),
    "source_dir-key-of-a-json-document": Spelling(
        legacy=_document_naming_the_directory("source_dir"),
        noun=lambda _: ["scan", "fs", "src", *FAILS_FAST],
        names="ash scan fs",
    ),
    "source-dir-flag-key-of-a-json-document": Spelling(
        legacy=_document_naming_the_directory("--source-dir"),
        noun=lambda _: ["scan", "fs", "src", *FAILS_FAST],
        names="ash scan fs",
    ),
    "workspace-option-on-bare-ash": Spelling(
        legacy=lambda tmp_path: ["--workspace", _missing_workspace_file(tmp_path)],
        noun=lambda tmp_path: [
            "scan",
            "workspace",
            _missing_workspace_file(tmp_path),
        ],
        names="ash scan workspace",
    ),
    "workspace-option-on-scan-without-subject": Spelling(
        legacy=lambda tmp_path: [
            "scan",
            "--workspace",
            _missing_workspace_file(tmp_path),
        ],
        noun=lambda tmp_path: [
            "scan",
            "workspace",
            _missing_workspace_file(tmp_path),
        ],
        names="ash scan workspace",
    ),
    **{
        verb: Spelling(
            legacy=_results_argv(verb),
            noun=lambda tmp_path, verb=verb: [
                "results",
                *_results_argv(verb)(tmp_path),
            ],
            names=f"ash results {verb}",
        )
        for verb in ("report", "merge", "inspect")
    },
    "build-image": Spelling(
        legacy=lambda _: ["build-image", "--no-run"],
        noun=lambda _: ["container", "build", "--no-run"],
        names="ash container build",
    ),
}


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """A working directory with no config of its own, and an image build that builds
    nothing: the build command's scan is recorded, not run."""
    (tmp_path / "src").mkdir()
    monkeypatch.chdir(tmp_path)
    builds: List[dict] = []
    monkeypatch.setattr(
        "automated_security_helper.cli.image.run_ash_scan",
        lambda **kwargs: builds.append(kwargs),
    )
    return builds


@pytest.mark.parametrize("name", list(SPELLINGS))
def test_a_legacy_spelling_prints_one_line_on_stderr(name, tmp_path, isolated):
    spelling = SPELLINGS[name]

    result = _invoke(spelling.legacy(tmp_path))

    lines = _deprecation_lines(result.stderr)
    assert len(lines) == 1, result.stderr
    assert spelling.names in lines[0], lines[0]
    assert "4.0" in lines[0], lines[0]
    assert _deprecation_lines(result.stdout) == [], (
        "a script's stdout is never handed the line"
    )


@pytest.mark.parametrize("name", list(SPELLINGS))
def test_a_legacy_spelling_keeps_the_nouns_stdout_and_exit_code(
    name, tmp_path, isolated
):
    """The rows stop before the command prints, or print on stderr, so this mostly
    compares exit codes; STDOUT_SPELLINGS below holds the rows that print."""
    spelling = SPELLINGS[name]

    legacy = _invoke(spelling.legacy(tmp_path))
    noun = _invoke(spelling.noun(tmp_path))

    assert legacy.exit_code == noun.exit_code, (legacy.output, noun.output)
    assert legacy.stdout == noun.stdout


@pytest.mark.parametrize("name", list(SPELLINGS))
def test_the_noun_spelling_prints_no_deprecation_line(name, tmp_path, isolated):
    result = _invoke(SPELLINGS[name].noun(tmp_path))

    assert _deprecation_lines(result.stderr) == [], result.stderr
    assert _deprecation_lines(result.stdout) == [], result.stdout
    assert "deprecat" not in result.output.lower(), result.output


def test_both_build_spellings_start_the_same_build(tmp_path, isolated):
    """The rows above compare what the two spellings print; this one, that the
    recorded build is the same, so the stand-in is not hiding a difference."""
    _invoke(SPELLINGS["build-image"].legacy(tmp_path))
    _invoke(SPELLINGS["build-image"].noun(tmp_path))

    assert len(isolated) == 2
    assert isolated[0] == isolated[1]


def test_a_document_without_the_deprecated_key_prints_no_deprecation_line(
    tmp_path, isolated
):
    """The control for the two document rows: the fs skeleton as it is generated
    (it does not list ``source_dir``) and a document that uses the ``path`` key run as
    ``ash scan fs src`` runs, and say nothing."""
    skeleton = _invoke(["scan", "fs", "--generate-cli-skeleton"])
    assert skeleton.exit_code == 0, skeleton.output
    noun = _invoke(["scan", "fs", "src", *FAILS_FAST])

    for name, document in (
        ("skeleton.json", skeleton.stdout),
        ("path.json", json.dumps({"path": "src"})),
    ):
        (tmp_path / name).write_text(document, encoding="utf-8")

        result = _invoke(
            ["scan", "fs", "--cli-json-input", str(tmp_path / name), *FAILS_FAST]
        )

        assert result.exit_code == noun.exit_code, (name, result.output)
        assert _deprecation_lines(result.stderr) == [], (name, result.stderr)
        assert _deprecation_lines(result.stdout) == [], (name, result.stdout)


def _saved_results(tmp_path: Path) -> List[str]:
    """The options that make ``report`` print, as text, the results file saved in a
    scratch output directory. The file is written once, so both spellings read the
    same one."""
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    output = tmp_path / "saved-output"
    output.mkdir(exist_ok=True)
    saved = output / "ash_aggregated_results.json"
    if not saved.exists():
        saved.write_text(
            AshAggregatedResults().model_dump_json(by_alias=True), encoding="utf-8"
        )
    return ["--output-dir", str(output), "--format", "text"]


#: One row for each group that moved whose command prints something on stdout, so
#: the comparison below is of text and not of two empty strings.
STDOUT_SPELLINGS = {
    "report-as-text": Spelling(
        legacy=lambda tmp_path: ["report", *_saved_results(tmp_path)],
        noun=lambda tmp_path: ["results", "report", *_saved_results(tmp_path)],
        names="ash results report",
        prints="ASH SECURITY SCAN REPORT",
    ),
    "build-image-skeleton": Spelling(
        legacy=lambda _: ["build-image", "--generate-cli-skeleton"],
        noun=lambda _: ["container", "build", "--generate-cli-skeleton"],
        names="ash container build",
        prints='"no_run"',
    ),
}

#: The rows whose old spelling prints its line. A skeleton only lists what a command
#: takes, which is not a use of it, so no spelling warns for one.
WARNS = {"report-as-text"}


def _stable(stdout: str) -> str:
    """*stdout* without the one line a text report stamps with the second it was
    made, which two runs a second apart do not share."""
    return "\n".join(
        line
        for line in stdout.splitlines()
        if not line.startswith("Report generated by ")
    )


@pytest.mark.parametrize("name", list(STDOUT_SPELLINGS))
def test_a_legacy_spelling_that_prints_keeps_the_nouns_stdout(name, tmp_path, isolated):
    spelling = STDOUT_SPELLINGS[name]

    legacy = _invoke(spelling.legacy(tmp_path))
    noun = _invoke(spelling.noun(tmp_path))

    assert legacy.exit_code == noun.exit_code == 0, (legacy.output, noun.output)
    assert spelling.prints in noun.stdout, noun.stdout
    assert _stable(legacy.stdout) == _stable(noun.stdout)
    lines = _deprecation_lines(legacy.stderr)
    if name in WARNS:
        assert len(lines) == 1, legacy.stderr
        assert spelling.names in lines[0], lines[0]
    else:
        assert lines == [], legacy.stderr
    assert _deprecation_lines(noun.stderr) == [], noun.stderr


def test_the_skeleton_without_a_subject_adds_the_workspace_and_deprecated_keys():
    """The one stdout an old spelling does not share with its noun. ``ash scan`` with
    no subject still takes the workspace options, as it always did, and ``fs`` does
    not, so its skeleton lists the four keys of those options as well. It lists the two
    deprecated keys too, ``source_dir`` and ``scanners``, which the skeleton of ``fs``
    leaves out so that filling it in never names one: the form with no subject is
    deprecated as a whole and keeps its template as it was. ``fs`` alone takes
    ``--archive``, so only its skeleton lists that key. Everything else is the same,
    and neither prints a line: a skeleton only lists what a command takes."""
    legacy = _invoke(["scan", "--generate-cli-skeleton"])
    noun = _invoke(["scan", "fs", "--generate-cli-skeleton"])

    assert legacy.exit_code == noun.exit_code == 0, (legacy.output, noun.output)
    legacy_keys, noun_keys = json.loads(legacy.stdout), json.loads(noun.stdout)
    assert set(legacy_keys) - set(noun_keys) == {
        "workspace",
        "workspace_config",
        "allow_missing_projects",
        "dry_run",
        "source_dir",
        "scanners",
    }
    assert set(noun_keys) - set(legacy_keys) == {"archive"}
    shared = set(noun_keys) & set(legacy_keys)
    assert {key: legacy_keys[key] for key in shared} == {
        key: noun_keys[key] for key in shared
    }
    assert '"path"' in noun.stdout
    assert _deprecation_lines(legacy.stderr) == [], legacy.stderr
    assert _deprecation_lines(noun.stderr) == [], noun.stderr


# --------------------------------------------------------------------------- #
# Hints, help text and shipped markdown name the spellings that do not warn
# --------------------------------------------------------------------------- #


def test_the_config_commands_source_dir_help_names_the_scan_fs_argument():
    from automated_security_helper.cli.config import _SOURCE_DIR_HELP

    assert "`ash scan fs <path>`" in _SOURCE_DIR_HELP, _SOURCE_DIR_HELP
    assert "--source-dir`" not in _SOURCE_DIR_HELP, _SOURCE_DIR_HELP


def test_an_old_unused_suppressions_report_suggests_scan_fs(tmp_path):
    from automated_security_helper.cli.config import config_app
    from tests.utils.unused_report_layout import ENTRY, lay_out

    config, _path = lay_out(
        tmp_path, {"unused_suppressions": [ENTRY]}, age_seconds=7200
    )

    result = CliRunner().invoke(
        config_app, ["lint", "--config", str(config), "--fix-unused"], input="n\n"
    )

    assert "   Consider running a fresh scan: ash scan fs" in (
        result.output.splitlines()
    ), result.output


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(("container", "build"), id="container-build"),
        pytest.param(("build-image",), id="build-image"),
    ],
)
def test_the_container_build_help_names_scan_fs_for_a_scan_with_scan_options(path):
    """Both spellings show the one help text. The deprecated one carried a copy of
    its own that still sent a reader to a scan that warns."""
    from automated_security_helper.cli.main import BUILD_HELP

    command = typer.main.get_command(app)
    for name in path:
        command = command.commands[name]

    assert command.help.strip().endswith(BUILD_HELP.strip()), command.help
    assert "run `ash scan fs --mode container`" in command.help, command.help
    assert "`ash scan --mode container`" not in command.help, command.help


def test_the_merge_ignore_suppressions_help_names_scan_fs():
    merge = typer.main.get_command(app).commands["results"].commands["merge"]
    (option,) = [p for p in merge.params if "--ignore-suppressions" in p.opts]

    assert "'ash scan fs --ignore-suppressions'" in option.help, option.help


def test_a_report_with_no_results_suggests_scan_fs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    result = _invoke(
        ["results", "report", "--output-dir", str(tmp_path / "no-such-output")]
    )

    text = _one_line(result.stderr)
    assert "No scan results found" in text, text
    assert "Run 'ash scan fs' first" in text, text


@pytest.mark.parametrize("field", ["annotate", "fold"])
def test_the_deduplication_settings_name_the_cli_flag_on_scan_fs_and_results_report(
    field,
):
    from automated_security_helper.config.ash_config import AshDeduplicationConfig

    description = AshDeduplicationConfig.model_fields[field].description

    assert "on `ash scan fs` and `ash results report`." in description, description


class _Workspace(BaseModel):
    """Stands in for the results' ``workspace`` record: any model, not None."""


def _workspace_model():
    model = MagicMock()
    model.to_simple_dict.return_value = {"a": 1}
    model.sarif = None
    model.metadata.generated_at = "2026-01-15T12:00:00+00:00"
    model.metadata.workspace_project = None
    model.workspace = _Workspace()
    return model


def _context(tmp_path):
    from automated_security_helper.base.plugin_context import PluginContext

    return PluginContext(
        source_dir=Path(tmp_path / "src"),
        output_dir=Path(tmp_path / "output"),
        work_dir=Path(tmp_path / "work"),
    )


def test_s3_on_workspace_results_suggests_results_report(tmp_path):
    from automated_security_helper.plugin_modules.ash_aws_plugins import s3_reporter

    reporter = s3_reporter.S3Reporter(
        context=_context(tmp_path),
        config=s3_reporter.S3ReporterConfig(
            options=s3_reporter.S3ReporterConfigOptions(
                aws_region="us-west-2", bucket_name="a-bucket"
            )
        ),
    )
    reporter._plugin_log = MagicMock()

    with patch.object(s3_reporter, "boto3") as boto3:
        assert reporter.report(_workspace_model()) is None
    boto3.Session.assert_not_called()

    message = reporter._plugin_log.call_args[0][0]
    assert "Run ash results report with --output-dir" in message, message


def test_cloudwatch_logs_on_workspace_results_suggests_results_report(tmp_path):
    from automated_security_helper.plugin_modules.ash_aws_plugins import (
        cloudwatch_logs_reporter as cloudwatch,
    )

    reporter = cloudwatch.CloudWatchLogsReporter(
        context=_context(tmp_path),
        config=cloudwatch.CloudWatchLogsReporterConfig(
            options=cloudwatch.CloudWatchLogsReporterConfigOptions(
                aws_region="us-west-2",
                log_group_name="a-log-group",
                log_stream_name="a-stream",
            )
        ),
    )
    reporter._plugin_log = MagicMock()

    with patch.object(cloudwatch, "boto3") as boto3:
        assert reporter.report(_workspace_model()) is None
    boto3.client.assert_not_called()

    message = reporter._plugin_log.call_args[0][0]
    assert "Run ash results report with --output-dir" in message, message


def test_security_hub_on_workspace_results_suggests_results_report():
    from automated_security_helper.plugin_modules.ash_aws_plugins.security_hub_reporter import (
        _workspace_results_message,
    )

    message = _workspace_results_message(
        SimpleNamespace(workspace=SimpleNamespace(projects=[]))
    )

    assert "Run ash results report with --output-dir" in message, message


def test_security_hub_with_no_scanned_directory_suggests_scan_fs(tmp_path, monkeypatch):
    from automated_security_helper.plugin_modules.ash_aws_plugins import (
        security_hub_reporter as securityhub,
    )

    printed: List[str] = []
    monkeypatch.setattr(
        securityhub, "echo", lambda message, err=False, **_: printed.append(message)
    )
    monkeypatch.setattr(
        "automated_security_helper.utils.scan_source.why_no_scan_source",
        lambda source_dir, environ: "The scan recorded no directory.",
    )
    securityhub.reset_no_scan_source_notice()
    try:
        securityhub.SecurityHubReporter._notify_no_scan_source(
            SimpleNamespace(context=SimpleNamespace(source_dir=tmp_path))
        )
    finally:
        securityhub.reset_no_scan_source_notice()

    (notice,) = printed
    assert "To archive, scan with `ash scan fs --mode container`" in notice, notice


def test_the_markdown_reports_cut_note_names_results_inspect(test_plugin_context):
    from automated_security_helper.config.default_config import get_default_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from automated_security_helper.plugin_modules.ash_builtin.reporters.markdown_reporter import (
        MarkdownReporter,
        MarkdownReporterConfig,
        MarkdownReporterConfigOptions,
    )
    from automated_security_helper.schemas.sarif_schema_model import SarifReport
    from tests.utils.scanner_thresholds import without_scanner_thresholds

    model = AshAggregatedResults(ash_config=get_default_config())
    without_scanner_thresholds(model)
    model.ash_config.global_settings.severity_threshold = "MEDIUM"
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "ASH"}},
                    "results": [
                        {
                            "ruleId": f"ERR-{index}",
                            "level": "error",
                            "message": {"text": f"actionable {index}"},
                            "properties": {"scanner_name": "bandit"},
                        }
                        for index in range(3)
                    ],
                    "invocations": [],
                }
            ],
        }
    )
    reporter = MarkdownReporter(
        context=test_plugin_context,
        config=MarkdownReporterConfig(
            options=MarkdownReporterConfigOptions(max_detailed_findings=2)
        ),
    )

    text = _one_line(reporter.report(model))

    assert "Showing 2 of 3 total actionable findings" in text, text
    assert "use `ash results inspect findings` to review the full set" in text, text


def test_ferret_scans_show_suppressed_refusal_names_scan_fs():
    from automated_security_helper.plugin_modules.ash_ferret_plugins.ferret_scanner import (
        UNSUPPORTED_FERRET_OPTIONS,
    )

    reason = UNSUPPORTED_FERRET_OPTIONS["show_suppressed"]

    assert "ash scan fs --ignore-suppressions reports them" in reason, reason


def test_comparing_sharded_results_is_refused_naming_results_merge():
    from automated_security_helper.utils.finding_diff import (
        ComparabilityRefusal,
        check_comparable,
    )

    sharded = SimpleNamespace(
        workspace=None,
        metadata=SimpleNamespace(shard=object()),
        baseline_filtered=False,
    )

    with pytest.raises(ComparabilityRefusal) as refused:
        check_comparable(sharded)

    assert str(refused.value) == (
        "use ash results merge before comparing sharded results"
    )


#: A terminal color sequence, which the console may write around a hint's markup.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def test_the_next_steps_after_a_scan_with_findings_name_results_report_and_inspect(
    tmp_path, monkeypatch, capsys
):
    """The block every scan with actionable findings ends with: each command it
    tells the reader to run is one that prints no deprecation line."""
    from automated_security_helper.interactions.run_ash_scan import (
        ScanOptions,
        _print_summary,
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_ACTUAL_OUTPUT_DIR", raising=False)
    opts = ScanOptions(source_dir=tmp_path, output_dir=tmp_path / "out")

    _print_summary(None, opts, scan_start_time=0.0, actionable_findings=1)

    lines = [
        _one_line(line) for line in _ANSI.sub("", capsys.readouterr().out).splitlines()
    ]
    assert (
        "2. Use ash results report to view a short text summary of the scan in your "
        "terminal"
    ) in lines, lines
    assert (
        "3. Use ash results inspect findings to explore the findings interactively"
    ) in lines, lines
    assert [line for line in lines if _is_legacy(line)] == []


def test_the_scan_help_says_to_review_the_result_with_results_inspect():
    from automated_security_helper.cli.scan import run_ash_scan_cli_command
    from automated_security_helper.cli.scan_group import (
        run_ash_scan_fs_cli_command,
        run_ash_scan_workspace_cli_command,
    )

    for args in (
        ["scan", "fs", "--help"],
        ["scan", "workspace", "--help"],
        ["scan", "--help"],
    ):
        result = _invoke(args)
        assert result.exit_code == 0, result.output
        assert "Review the result with: ash results inspect findings" in (
            _one_line(result.stdout)
        ), args
    # The root's scan callback carries the same docstring as `fs`, which is built
    # from it; `ash --help` shows the app's own help instead.
    for function in (
        run_ash_scan_fs_cli_command,
        run_ash_scan_workspace_cli_command,
        run_ash_scan_cli_command,
    ):
        assert "Review the result with: ash results inspect findings" in (
            _one_line(function.__doc__)
        ), function.__name__


def test_the_shard_index_help_says_to_recombine_the_shards_with_results_merge():
    root = typer.main.get_command(app)
    for command in (root, root.commands["scan"].commands["fs"]):
        (option,) = [p for p in command.params if "--shard-index" in p.opts]

        assert "recombine them with 'ash results merge'" in option.help, option.help


def test_an_option_a_command_does_not_take_is_refused_pointing_at_scan_fs():
    """A scan option given before a command that has no such option is refused. The
    refusal used to advise leaving the command out, which is the bare root, a form
    that warns, and then to run ``ash scan fs`` with ``--scanners``, which warns as
    well: it names the options that replace it."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(["--scanners", "bandit", "results", "report"])

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "'ash results report' does not take --scanners" in text, text
    assert (
        "or run 'ash scan fs' with --only-scanners or --add-scanners, which replace "
        "--scanners."
    ) in text, text
    assert "leave out" not in text, text


#: The CLI's own command tree, read once.
_ROOT = typer.main.get_command(app)
#: The command the rows below give the root's options to. It takes almost none of the
#: scan's options, so nearly every option of the root is refused before it.
_RESULTS_REPORT = _ROOT.commands["results"].commands["report"]


def _spellings(param) -> set:
    return {*param.opts, *param.secondary_opts}


def _takes(command, param) -> bool:
    """Whether *command* takes the root's *param* as the root decides it (cli/main.py,
    ``_options_for_subcommand``): by name, or by a spelling they share."""
    return any(
        own.name == param.name or _spellings(own) & _spellings(param)
        for own in command.params
    )


#: Every option of the root that ``ash results report`` does not take and the reader
#: can see, read from the CLI, so an option the scan gains has its row. Typer's
#: completion options act when they are parsed and are no option of the scan. The
#: hidden options, which container mode passes to the scan inside the container, have
#: a row of their own below.
_REFUSED_BEFORE_REPORT = [
    param
    for param in _ROOT.params
    if param.param_type_name == "option"
    and param.expose_value
    and not param.is_eager
    and not param.hidden
    and not _takes(_RESULTS_REPORT, param)
]


#: The click types that read a number, by class name. Typer builds its options from the
#: click it ships (``typer._click``), whose int type is named ``int``, so neither the
#: type's name nor an ``isinstance`` against the ``click`` package tells a number.
_NUMBER_TYPES = ("IntParamType", "FloatParamType")

#: A remote repository url the clone request rules accept (cli/mcp/source_delivery.py,
#: ``validated_remote_clone_request``). Its host is under the reserved ``.invalid``
#: domain, so it names no machine, and the rows' clone is a stand-in.
_REMOTE_URL = "https://example.invalid/repository.git"


def _baseline_file(elsewhere: Path) -> str:
    """The results of an earlier full scan, saved outside the scanned directory, as a
    ``--baseline`` must be."""
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    path = elsewhere / "baseline.json"
    path.write_text(
        AshAggregatedResults().model_dump_json(by_alias=True), encoding="utf-8"
    )
    return str(path)


def _image_archive(elsewhere: Path) -> str:
    """An uncompressed tar with one member, the shape ``--image-archive`` checks before
    the scan starts (utils/image_payload_refusals.py)."""
    path = elsewhere / "image.tar"
    content = b"[]"
    member = tarfile.TarInfo("manifest.json")
    member.size = len(content)
    with tarfile.open(path, "w") as archive:
        archive.addfile(member, io.BytesIO(content))
    return str(path)


def _image_layout(elsewhere: Path) -> str:
    """A directory holding the ``oci-layout`` marker file, the shape ``--image-layout``
    checks before the scan starts."""
    layout = elsewhere / "layout"
    layout.mkdir(exist_ok=True)
    (layout / "oci-layout").write_text(
        '{"imageLayoutVersion": "1.0.0"}', encoding="utf-8"
    )
    return str(layout)


def _workspace_policy(elsewhere: Path) -> str:
    """A workspace policy file that states no policy, which a workspace scan reads."""
    path = elsewhere / "policy.yaml"
    path.write_text("{}\n", encoding="utf-8")
    return str(path)


#: The options whose value the scan reads before it starts, each with what makes a
#: value it takes: the file or directory the option names, or a remote url.
_VALUE_MADE_FOR = {
    "baseline": _baseline_file,
    "image_archive": _image_archive,
    "image_layout": _image_layout,
    "source_git": lambda _elsewhere: _REMOTE_URL,
    "workspace_config": _workspace_policy,
}


def _given(param, elsewhere: Path) -> List[str]:
    """*param* as a command line gives it: its first long spelling, and a value the
    scan takes. An option whose value the scan reads before it starts gets the value
    ``_VALUE_MADE_FOR`` makes, in *elsewhere*, outside the directory the rows scan;
    any other a choice its first, a number ``1``, and anything else, a string or a
    path, ``src``."""
    spelling = next(opt for opt in param.opts if opt.startswith("--"))
    if param.is_flag:
        return [spelling]
    made = _VALUE_MADE_FOR.get(param.name)
    if made is not None:
        return [spelling, made(elsewhere)]
    choices = getattr(param.type, "choices", None)
    if choices:
        return [spelling, str(getattr(choices[0], "value", choices[0]))]
    if any(kind.__name__ in _NUMBER_TYPES for kind in type(param.type).__mro__):
        return [spelling, "1"]
    return [spelling, "src"]


@pytest.fixture
def elsewhere(tmp_path_factory) -> Path:
    """A directory outside the one the rows scan, for the files their options name."""
    return tmp_path_factory.mktemp("given")


@pytest.fixture
def scan_stops_at_its_entry(monkeypatch, tmp_path) -> Iterator[List[dict]]:
    """A scan that makes every check the CLI makes before it scans, then records its
    arguments instead of scanning, and exits 0.

    What those checks read beyond the command line is there: the results of an earlier
    scan in the default output directory, which ``--use-existing`` reports. The two
    reads of a git repository are answered here: the clone of ``--source-git``, which
    the CLI makes once the request passes its rules, is a directory of the test's own,
    and ``--staged`` finds one file staged. The process environment is put back when
    the test ends, whatever an option wrote to it before the scan: the variable
    ``--allow-in-tree-tools`` sets, or one that an option the tests are generated
    from gains."""
    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from automated_security_helper.utils.subprocess_utils import (
        ALLOW_IN_TREE_TOOLS_ENV,
    )

    calls: List[dict] = []
    monkeypatch.setattr(
        "automated_security_helper.cli.scan.run_ash_scan",
        lambda **kwargs: calls.append(kwargs),
        raising=True,
    )
    monkeypatch.setattr(
        "automated_security_helper.cli.scan._clone_git_source",
        lambda ctx, url, ref, depth: str(tmp_path / "src"),
        raising=True,
    )
    monkeypatch.setattr(
        "automated_security_helper.utils.staged_files.staged_files_for_source",
        lambda source_dir: ["staged.py"],
        raising=True,
    )
    output = tmp_path / ".ash" / "ash_output"
    output.mkdir(parents=True, exist_ok=True)
    (output / "ash_aggregated_results.json").write_text(
        AshAggregatedResults().model_dump_json(by_alias=True), encoding="utf-8"
    )
    # Inside the container the scan does not print its --scanners line.
    monkeypatch.delenv("ASH_IN_CONTAINER", raising=False)
    monkeypatch.setenv(ALLOW_IN_TREE_TOOLS_ENV, "0")
    with patch.dict(os.environ):
        yield calls


#: The scan a refusal tells the reader to run instead, and what to give it: ``it`` or
#: ``them`` for the options as they were typed, or the spellings to give in their place.
_RUN_INSTEAD = re.compile(
    r"or run '(?P<command>ash scan [^']+)'(?: with (?P<what>[^.]+))?\."
)
#: What the reader types for each placeholder of the command a refusal names, other
#: than ``<file>`` (``_workspace_file``): a directory for ``<path>``, a remote url for
#: ``<url>``, and for the shard option a refusal adds beside the other a number that
#: makes a selection with the ``1`` the rows give that other one
#: (``0 <= index < count``).
_PLACEHOLDERS = {
    "<path>": "src",
    "<url>": _REMOTE_URL,
    "<count>": "2",
    "<index>": "0",
}


def _workspace_file(tmp_path: Path) -> str:
    """A workspace file whose one folder is the ``src`` directory the ``isolated``
    fixture makes, so a workspace scan plans it and reaches its entry."""
    path = tmp_path / "rows.code-workspace"
    path.write_text(json.dumps({"folders": [{"path": "src"}]}), encoding="utf-8")
    return str(path)


def _named_spellings(what: str) -> List[str]:
    """The spellings *what* tells the reader to give: the first of two offered as
    alternatives, and never the one they replace."""
    offered = re.sub(r", which replaces? --[\w-]+", "", what)
    offered = re.sub(r"(--[\w-]+) or --[\w-]+", r"\1", offered)
    return re.findall(r"--[\w-]+", offered)


def _run_instead(
    text: str, given: List[str], tmp_path: Path, elsewhere: Path
) -> List[str]:
    """The command line the refusal *text* names, as a reader would type it: a
    workspace file for ``<file>`` that names a directory there, each other placeholder
    as ``_PLACEHOLDERS`` gives it, and each option it names given a value the scan
    takes."""
    match = _RUN_INSTEAD.search(text)
    assert match, f"the refusal names no scan to run: {text}"
    words = match["command"].split()[1:]
    argv = [
        _workspace_file(tmp_path) if word == "<file>" else _PLACEHOLDERS.get(word, word)
        for word in words
    ]
    what = match["what"]
    if what in ("it", "them"):
        return [*argv, *given]
    subject = _ROOT.commands["scan"].commands[words[1]]
    for spelling in _named_spellings(what or ""):
        owners = [param for param in subject.params if spelling in _spellings(param)]
        assert owners, f"'ash scan {words[1]}' has no {spelling}: {text}"
        argv += [spelling, *_given(owners[0], elsewhere)[1:]]
    return argv


def _assert_it_runs_without_a_warning(result) -> None:
    """The scan ran: it refused nothing, by its exit status (the stand-in scan exits 0
    once every check the CLI makes before it scans has passed), and it printed no
    deprecation line on either stream."""
    from automated_security_helper.core.enums import AshExitCode

    assert result.exit_code == AshExitCode.SUCCESS, result.output
    assert _deprecation_lines(result.stderr) == [], result.stderr
    assert _deprecation_lines(result.stdout) == [], result.stdout


#: The options with which the CLI ends before the scan entry, by design, and exits 0.
_ENDS_BEFORE_THE_SCAN = (
    # Prints the version and exits.
    "version",
    # Prints a workspace scan's plan and exits (``_exit_with_workspace_dry_run``).
    "dry_run",
)


def _assert_it_reached_the_scan_entry(
    param, argv: List[str], calls: List[dict], tmp_path: Path
) -> None:
    """The stand-in recorded the scan *argv* runs, at least one call, unless *param*
    is an option with which the CLI ends before the scan entry, which leaves none. A
    scan given the PATH argument (``ash scan fs src``) was handed that directory. Only
    the ``source_dir`` keyword is read, so one the call gains does not fail the test."""
    if param.name in _ENDS_BEFORE_THE_SCAN:
        assert calls == [], calls
        return
    assert calls, f"no scan reached its entry: {argv}"
    if argv[:3] == ["scan", "fs", _PLACEHOLDERS["<path>"]]:
        directory = (tmp_path / _PLACEHOLDERS["<path>"]).resolve()
        scanned = calls[0]["source_dir"]
        assert Path(scanned).resolve() == directory, scanned


@pytest.mark.parametrize(
    "param",
    _REFUSED_BEFORE_REPORT,
    ids=[param.name for param in _REFUSED_BEFORE_REPORT],
)
def test_the_scan_a_refused_root_option_is_sent_to_takes_it_without_a_warning(
    param, tmp_path, isolated, elsewhere, scan_stops_at_its_entry
):
    """The rule of this file's second half, for every option of the root the reader
    can see: the refusal names a scan to run with the option, and that scan runs with
    it, under a spelling that prints no deprecation line. ``--scanners`` goes as the
    options that replace it, ``--source-dir`` as the PATH argument of ``ash scan fs``,
    the workspace options, which ``ash scan fs`` does not take, to ``ash scan
    workspace``, and an option the scan refuses without another (``--staged``, the
    clone options of ``--source-git``, either shard option) with that other one. The
    scan is judged by its exit status: one that refuses the option, or what the refusal
    gave beside it, fails the row. The stand-in judges it too: the scan reaches its
    entry, except for the options in ``_ENDS_BEFORE_THE_SCAN``, which the CLI answers
    before it scans."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    given = _given(param, elsewhere)

    refused = _invoke([*given, "results", "report"])

    text = _one_line(refused.output)
    assert refused.exit_code == ASH_EXIT_USAGE_ERROR, refused.output
    assert f"'ash results report' does not take {given[0]}" in text, text

    argv = _run_instead(text, given, tmp_path, elsewhere)

    result = _invoke(argv)

    _assert_it_runs_without_a_warning(result)
    _assert_it_reached_the_scan_entry(param, argv, scan_stops_at_its_entry, tmp_path)


#: Every option of the root a scan subject does not take and the reader can see, with
#: the subject, read from the CLI: the workspace options before ``fs``, the directory
#: options before ``workspace``. The hidden options have a test of their own below.
_REFUSED_BEFORE_A_SUBJECT = [
    pytest.param(subject, param, id=f"{subject}-{param.name}")
    for subject, command in sorted(_ROOT.commands["scan"].commands.items())
    for param in _ROOT.params
    if param.param_type_name == "option"
    and param.expose_value
    and not param.is_eager
    and not param.hidden
    and not _takes(command, param)
]


@pytest.mark.parametrize(("subject", "param"), _REFUSED_BEFORE_A_SUBJECT)
def test_a_root_option_a_subject_refuses_is_sent_where_it_runs_without_a_warning(
    subject, param, tmp_path, isolated, elsewhere, scan_stops_at_its_entry
):
    """The same rule when the command that refuses the option is a scan subject: the
    refusal never names that subject, and the scan it names runs with the option, and
    with what the refusal gave beside it, without a deprecation line. Only
    ``--workspace`` before ``ash scan workspace`` is sent to no scan: the subject that
    takes its place is the one that refused it. As above, the scan reaches its entry,
    except for the options in ``_ENDS_BEFORE_THE_SCAN``."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    given = _given(param, elsewhere)
    target = "src" if subject == "fs" else _missing_workspace_file(tmp_path)

    refused = _invoke([*given, "scan", subject, target])

    text = _one_line(refused.output)
    assert refused.exit_code == ASH_EXIT_USAGE_ERROR, refused.output
    assert f"'ash scan {subject}' does not take {given[0]}" in text, text
    assert f"or run 'ash scan {subject}" not in text, text
    if (subject, param.name) == ("workspace", "workspace"):
        assert "or run 'ash scan" not in text, text
        assert "drop it or give it after a subcommand that takes it." in text, text
        return

    argv = _run_instead(text, given, tmp_path, elsewhere)

    result = _invoke(argv)

    _assert_it_runs_without_a_warning(result)
    _assert_it_reached_the_scan_entry(param, argv, scan_stops_at_its_entry, tmp_path)


#: The hidden options of the root a scan subject does not take, with the subject.
#: Container mode passes each to the scan inside the container, so a refusal names no
#: scan to run with one (``ScanTyperGroup.command_taking``). The list is empty while
#: both subjects take every hidden option; the test below holds the rule for the day
#: one does not.
_HIDDEN_REFUSED_BEFORE_A_SUBJECT = [
    (subject, param)
    for subject, scan_command in sorted(_ROOT.commands["scan"].commands.items())
    for param in _ROOT.params
    if param.param_type_name == "option"
    and param.hidden
    and not _takes(scan_command, param)
]


def test_a_hidden_root_option_a_subject_refuses_is_sent_to_no_scan(
    tmp_path, isolated, elsewhere, scan_stops_at_its_entry
):
    """``ScanTyperGroup.command_taking`` names no scan to run with a hidden option,
    also when a subject takes it, and a subject's refusal of one says to drop it. The
    test is not parametrized: the list it loops over is empty while both subjects take
    every hidden option, and an empty parameter list would be skipped."""
    from typer._click.core import Context

    from automated_security_helper.cli.scan_group import ScanTyperGroup
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    scan = _ROOT.commands["scan"]
    assert isinstance(scan, ScanTyperGroup), type(scan)
    hidden = next(
        param
        for param in _ROOT.params
        if param.param_type_name == "option"
        and param.hidden
        and _takes(scan.commands["fs"], param)
    )
    ctx = Context(scan, info_name="scan")

    named = scan.command_taking(
        ctx, [hidden], [hidden.opts[0]], refused_by=scan.commands["workspace"]
    )

    assert named is None, named
    for subject, param in _HIDDEN_REFUSED_BEFORE_A_SUBJECT:
        given = _given(param, elsewhere)
        target = "src" if subject == "fs" else _missing_workspace_file(tmp_path)

        result = _invoke([*given, "scan", subject, target])

        text = _one_line(result.output)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert f"'ash scan {subject}' does not take {given[0]}" in text, text
        assert "drop it or give it after a subcommand that takes it." in text, text
        assert "or run 'ash scan" not in text, text
    assert scan_stops_at_its_entry == [], scan_stops_at_its_entry


@pytest.mark.parametrize(
    ("words", "subject"),
    [
        pytest.param(["fs", "src"], "fs", id="the-directory-subject"),
        pytest.param(
            ["workspace", "w.code-workspace"], "workspace", id="the-workspace"
        ),
        pytest.param(["--mode", "local", "fs", "src"], "fs", id="after-an-option"),
        pytest.param(["src"], None, id="no-subject"),
        pytest.param([], None, id="nothing-after-scan"),
    ],
)
def test_the_scan_group_hands_back_the_subject_it_resolved_with_the_command(
    words, subject
):
    """The options given before ``scan`` are judged against the command that owns them
    and named by the subject the words name, which the group says in so many words:
    ``None`` for the form with no subject, where the legacy command runs. Nothing
    compares one command with another to tell the two apart."""
    from click import Context

    group = _ROOT.commands["scan"]
    ctx = Context(group, info_name="scan")

    command, named = group.forwarding_target(ctx, words)

    assert named == subject, (command, named)
    assert command is (
        group.commands[subject] if subject else group.legacy_command()
    ), command


def test_the_refusal_names_the_subject_even_when_the_group_has_no_legacy_command(
    monkeypatch, tmp_path, isolated, scan_stops_at_its_entry
):
    """``legacy_command`` falls back to ``fs`` when the scan group registers no legacy
    command, so the command an explicit ``fs`` resolves to is the command the
    subject-less form runs. With the subject after an option, the refusal of a root
    option ``fs`` does not take then named ``ash scan``, the form with no subject,
    where the reader typed ``ash scan --mode local fs``."""
    from automated_security_helper.cli import scan_group
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    group_init = scan_group.ScanTyperGroup.__init__

    def init_without_a_legacy_command(self, *args, **kwargs):
        group_init(self, *args, **kwargs)
        self._legacy = None

    monkeypatch.setattr(
        scan_group.ScanTyperGroup, "__init__", init_without_a_legacy_command
    )

    refused = _invoke(
        [
            "--workspace-config",
            str(tmp_path / "policy.yaml"),
            "scan",
            "--mode",
            "local",
            "fs",
            "src",
        ]
    )

    text = _one_line(refused.output)
    assert refused.exit_code == ASH_EXIT_USAGE_ERROR, refused.output
    assert "'ash scan fs' does not take --workspace-config" in text, text
    assert scan_stops_at_its_entry == [], scan_stops_at_its_entry


#: The hidden options of the root that ``ash results report`` does not take. Container
#: mode passes each to the scan inside the container, and their own refusals tell the
#: reader to leave them out.
_HIDDEN_REFUSED_BEFORE_REPORT = [
    param
    for param in _ROOT.params
    if param.param_type_name == "option"
    and param.hidden
    and not _takes(_RESULTS_REPORT, param)
]


@pytest.mark.parametrize(
    "param",
    _HIDDEN_REFUSED_BEFORE_REPORT,
    ids=[param.name for param in _HIDDEN_REFUSED_BEFORE_REPORT],
)
def test_a_hidden_root_option_refused_before_a_command_is_sent_to_no_scan(
    param, tmp_path, isolated, elsewhere
):
    """A refusal names no scan to run with a hidden option: it would send the reader to
    type an option only container mode passes, and the scan refuses some of them alone
    (``--config-from-scanned-repository`` marks a ``--config`` file the command line
    does not name)."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    given = _given(param, elsewhere)

    result = _invoke([*given, "results", "report"])

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert f"'ash results report' does not take {given[0]}" in text, text
    assert "drop it or give it after a subcommand that takes it." in text, text
    assert "or run 'ash scan" not in text, text


@pytest.mark.parametrize(
    ("args", "named", "hint"),
    [
        pytest.param(
            ["--workspace", "w.code-workspace", "--dry-run", "results", "report"],
            "'ash results report' does not take --workspace, --dry-run,",
            "or run 'ash scan workspace <file>' with --dry-run.",
            id="the-workspace-file-and-a-workspace-option",
        ),
        pytest.param(
            ["--workspace", "w.code-workspace", "scan", "fs", "src"],
            "'ash scan fs' does not take --workspace,",
            "or run 'ash scan workspace <file>'.",
            id="the-workspace-file-before-scan-fs",
        ),
        pytest.param(
            ["--dry-run", "scan", "--mode", "local", "fs", "src"],
            "'ash scan fs' does not take --dry-run, given before it "
            "(see 'ash scan fs --help')",
            "or run 'ash scan workspace <file>' with it.",
            id="a-workspace-option-before-a-subject-named-after-an-option",
        ),
        pytest.param(
            ["--baseline", "b.json", "scan", "workspace", "w.code-workspace"],
            "'ash scan workspace' does not take --baseline,",
            "or run 'ash scan fs' with it.",
            id="a-directory-option-before-scan-workspace",
        ),
    ],
)
def test_a_refused_root_option_is_sent_to_the_subject_that_takes_it(
    args, named, hint, tmp_path, isolated, scan_stops_at_its_entry
):
    """The scan the refusal names is the subject that takes the options, never the
    command that refused them, and the refusal names the subject a scan option was
    judged against, also when options came before the subject's name."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(args)

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert named in text, text
    assert hint in text, text
    assert scan_stops_at_its_entry == [], scan_stops_at_its_entry


@pytest.mark.parametrize(
    ("args", "named", "them"),
    [
        pytest.param(
            ["--dry-run", "--baseline", "b.json", "results", "report"],
            "'ash results report' does not take --dry-run, --baseline,",
            "them",
            id="options-no-one-subject-takes",
        ),
        pytest.param(
            [
                "--workspace",
                "a.code-workspace",
                "scan",
                "workspace",
                "b.code-workspace",
            ],
            "'ash scan workspace' does not take --workspace,",
            "it",
            id="the-workspace-file-before-the-subject-that-replaces-it",
        ),
    ],
)
def test_a_refusal_names_no_scan_when_no_other_subject_takes_the_options(
    args, named, them, tmp_path, isolated, scan_stops_at_its_entry
):
    """No subject takes ``--dry-run`` and ``--baseline`` together, and the subject that
    takes the place of ``--workspace`` is the one that refused it: the refusal names no
    scan rather than one that refuses the options too."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(args)

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert named in text, text
    assert f"drop {them} or give {them} after a subcommand that takes {them}." in text
    assert "or run 'ash scan" not in text, text
    assert scan_stops_at_its_entry == [], scan_stops_at_its_entry


@pytest.mark.parametrize(
    ("args", "hint"),
    [
        pytest.param(
            ["--staged", "results", "report"],
            "or run 'ash scan fs --mode precommit' with it.",
            id="staged-needs-the-precommit-mode",
        ),
        pytest.param(
            ["--git-ref", "main", "results", "report"],
            "or run 'ash scan fs --source-git <url>' with it.",
            id="git-ref-needs-a-clone",
        ),
        pytest.param(
            ["--git-depth", "5", "results", "report"],
            "or run 'ash scan fs --source-git <url>' with it.",
            id="git-depth-needs-a-clone",
        ),
        pytest.param(
            ["--git-ref", "main", "--git-depth", "5", "results", "report"],
            "or run 'ash scan fs --source-git <url>' with them.",
            id="both-clone-options-need-one-clone",
        ),
        pytest.param(
            ["--shard-index", "1", "results", "report"],
            "or run 'ash scan fs --shard-count <count>' with it.",
            id="shard-index-needs-a-count",
        ),
        pytest.param(
            ["--shard-count", "3", "results", "report"],
            "or run 'ash scan fs --shard-index <index>' with it.",
            id="shard-count-needs-an-index",
        ),
        pytest.param(
            ["--staged", "scan", "workspace", "w.code-workspace"],
            "or run 'ash scan fs --mode precommit' with it.",
            id="staged-refused-by-scan-workspace",
        ),
        pytest.param(
            ["--source-dir", "src", "--staged", "results", "report"],
            "or run 'ash scan fs <path> --mode precommit' with --staged.",
            id="the-path-and-an-option-that-needs-another",
        ),
        pytest.param(
            ["--scanners", "bandit", "--staged", "results", "report"],
            "or run 'ash scan fs --mode precommit' with --staged and --only-scanners "
            "or --add-scanners, which replace --scanners.",
            id="a-replaced-option-and-an-option-that-needs-another",
        ),
    ],
)
def test_a_refusal_sends_an_option_the_scan_needs_another_for_with_that_one(
    args, hint, tmp_path, isolated, scan_stops_at_its_entry
):
    """An option the scan refuses without another is sent to that scan with the other
    one: ``--staged`` with ``--mode precommit``, ``--git-ref`` and ``--git-depth`` with
    ``--source-git``, once for the two, and each shard option with the other. The
    other one goes in the command the refusal names, after the PATH argument, and the
    options as typed after ``with``."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(args)

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "does not take" in text, text
    assert hint in text, text
    assert scan_stops_at_its_entry == [], scan_stops_at_its_entry


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(
            ["--mode", "precommit", "--staged", "results", "report"],
            id="the-mode-given",
        ),
        pytest.param(
            ["--source-git", _REMOTE_URL, "--git-ref", "main", "results", "report"],
            id="the-clone-given",
        ),
        pytest.param(
            ["--shard-index", "0", "--shard-count", "2", "results", "report"],
            id="each-shard-option-given-beside-the-other",
        ),
    ],
)
def test_a_refusal_adds_no_option_the_reader_gave_beside_the_one_that_needs_it(
    args, tmp_path, isolated
):
    """The option a refusal would add is one the reader gave too, so the scan is named
    with the options as they were typed and nothing more."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(args)

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "'ash results report' does not take" in text, text
    assert "or run 'ash scan fs' with them." in text, text


def test_a_refusal_names_no_scan_when_the_mode_given_is_not_the_one_needed(
    tmp_path, isolated
):
    """``--staged`` needs ``--mode precommit``. With another mode given, no scan the
    refusal could name would run, so the refusal names none."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(["--mode", "local", "--staged", "results", "report"])

    text = _one_line(result.output)
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "'ash results report' does not take" in text, text
    assert "drop them or give them after a subcommand that takes them." in text, text
    assert "or run 'ash scan" not in text, text


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(["--staged"], id="staged"),
        pytest.param(["--git-ref", "main"], id="git-ref"),
        pytest.param(["--git-depth", "5"], id="git-depth"),
        pytest.param(["--shard-index", "1"], id="shard-index"),
        pytest.param(["--shard-count", "3"], id="shard-count"),
    ],
)
def test_the_stand_in_scan_refuses_an_option_given_without_the_one_it_needs(
    args, tmp_path, isolated, scan_stops_at_its_entry
):
    """The scan the rows above run still makes the check that refuses each of these
    options alone, so a row that runs one passes because the refusal gave the scan
    what it needs, not because the stand-in skipped the check."""
    from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

    result = _invoke(["scan", "fs", *args])

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert scan_stops_at_its_entry == []


def test_the_merge_warning_about_ignore_paths_names_scan_fs(monkeypatch):
    from automated_security_helper.cli import merge

    logger = MagicMock()
    monkeypatch.setattr(merge, "ASH_LOGGER", logger)
    config = SimpleNamespace(
        global_settings=SimpleNamespace(
            ignore_paths=[SimpleNamespace(path="vendor/", client_supplied=False)]
        )
    )

    merge._warn_ignore_paths_the_flag_cannot_lift(config)

    (message,) = [call.args[0] for call in logger.warning.call_args_list]
    assert "where ash scan fs --ignore-suppressions keeps them" in message, message


#: The subjects of ``ash scan``, read from the CLI's own scan group: a subject a later
#: change adds is accepted as soon as the group has it, and a subject a page names
#: before then is a command that does not exist.
_SCAN_SUBJECTS = tuple(typer.main.get_command(app).commands["scan"].commands)

#: The checkout's ``pyproject.toml``.
_PYPROJECT = Path(__file__).resolve().parents[3] / "pyproject.toml"
#: The programs it installs (``[project.scripts]``). Each runs the CLI, so a page may
#: name any of them where it names ``ash``.
_PROGRAMS = frozenset(
    tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))["project"]["scripts"]
)
#: The programs as the alternatives of a pattern, longest first so that ``ashv3`` is
#: not read as ``ash``.
_PROGRAM_NAMES = "|".join(
    re.escape(name) for name in sorted(_PROGRAMS, key=len, reverse=True)
)
#: A program as a page types it where it runs the CLI: one of those names, after any
#: directory path (``./ash``, ``/usr/local/bin/ash``). A name inside a longer word
#: (``bash``, ``my-ash``, ``x.ash``), or followed by anything but a space or the end of
#: the text (``automated-security-helper.git``), is no program.
_PROGRAM = re.compile(rf"(?<![\w./-])(?:[^\s`]*/)?(?:{_PROGRAM_NAMES})(?=\s|$)")


def _value_taking(params) -> dict[str, bool]:
    """Each spelling of the options among *params*, with whether the option takes a
    value: a flag or a counter stands alone."""
    return {
        spelling: not (param.is_flag or param.count)
        for param in params
        if param.param_type_name == "option"
        for spelling in _spellings(param)
    }


#: The root's options, by spelling, each with whether it takes a value. The root takes
#: every option the scan with no subject takes, so these are the options a command line
#: can hold before its command.
_ROOT_OPTIONS = _value_taking(_ROOT.params)


def _scan_options() -> dict[str, bool]:
    """The options the words after ``scan`` are read with, as the scan group reads them
    (cli/scan_group.py, ``_routing_params``): the root's, then each subject's that the
    root lacks, such as ``--archive``, which only ``fs`` takes."""
    options = dict(_ROOT_OPTIONS)
    scan = _ROOT.commands["scan"]
    for subject in _SCAN_SUBJECTS:
        for spelling, takes in _value_taking(scan.commands[subject].params).items():
            options.setdefault(spelling, takes)
    return options


_SCAN_OPTIONS = _scan_options()


def _no_scan_options() -> frozenset[str]:
    """The options that answer and exit, so that a command line given one runs no scan:
    ``--help``, ``--version`` and the two completion options, and any other option the
    root declares eager."""
    eager = {
        spelling
        for param in _ROOT.params
        if param.is_eager
        for spelling in _spellings(param)
    }
    return frozenset(
        {"--help", "--version", "--install-completion", "--show-completion", *eager}
    )


_NO_SCAN_OPTIONS = _no_scan_options()


@dataclass(frozen=True)
class _Run:
    """One program in a command and what the CLI makes of the words after it."""

    #: The text after the program's name.
    rest: str
    #: The root's options among those words, as spelled.
    options: list[str]
    #: The first word that is neither one of those options nor an option's value, or
    #: None when the words end first.
    command: str | None
    #: The words after the command.
    after: list[str]


def _read_options(words: list[str], takes: dict[str, bool]) -> tuple[int, list[str]]:
    """The index of the first of *words* that is neither an option nor an option's
    value, or ``len(words)`` when there is none, and the options before it as spelled.

    Read as the CLI reads them (cli/scan_group.py, ``first_positional``), with *takes*
    saying which options take a value: a long option takes the next word as its value
    unless it is a flag or carries ``=value``; in a cluster of short options the first
    that takes a value takes the rest of the cluster, or the next word when it is last,
    and one the CLI does not have ends the cluster. An option the CLI does not have
    takes no value, and nothing after a bare ``--`` is read.
    """
    options: list[str] = []
    expecting_value = False
    for index, word in enumerate(words):
        if expecting_value:
            expecting_value = False
        elif word == "--":
            break
        elif word.startswith("--"):
            name, equals, _ = word.partition("=")
            options.append(name)
            expecting_value = takes.get(name, False) and not equals
        elif word.startswith("-") and len(word) > 1:
            rest = word[1:]
            while rest:
                name, rest = f"-{rest[0]}", rest[1:]
                options.append(name)
                if name not in takes:
                    break
                if takes[name]:
                    expecting_value = not rest
                    break
        else:
            return index, options
    return len(words), options


def _runs(command: str) -> list[_Run]:
    """Each program in *command* with what the CLI makes of the words after it. A
    program given an option that only answers (``ash --version``) runs nothing, and is
    left out.

    A quote or a parenthesis at either end of a word is taken off before the words are
    read: the ``scan"`` of ``alias s="ash scan"`` is the command ``scan``, and the
    ``--version)`` of ``$(ash --version)`` is the option ``--version``. A word that
    becomes empty stays, so a quoted empty value keeps its place as the value of the
    option before it. ``rest``, which the checks for ``--source-dir`` and
    ``--scanners`` read, is the text as it was written."""
    runs: list[_Run] = []
    for program in _PROGRAM.finditer(command):
        end = program.end()
        rest = command[end:]
        words = [word.strip("\"'()") for word in rest.split()]
        index, options = _read_options(words, _ROOT_OPTIONS)
        if _NO_SCAN_OPTIONS.isdisjoint(options):
            word = words[index] if index < len(words) else None
            runs.append(_Run(rest, options, word, words[index + 1 :]))
    return runs


def _scan_subject(words: list[str], subjects) -> str | None:
    """The subject *words*, the words after ``scan``, name: the first word that is
    neither an option nor an option's value, when it is one of *subjects*. A word that
    is not one, and no word at all, is the scan with no subject: None."""
    index, _ = _read_options(words, _SCAN_OPTIONS)
    if index < len(words) and words[index] in subjects:
        return words[index]
    return None


def _no_subject_command(subjects) -> Callable[[str], bool]:
    """A check for the forms that run the scan with no subject, and so warn:
    ``ash scan`` with no word after its options, or a word that is not one of
    *subjects*, and a bare root with an option, long or short
    (``ash --mode container``, ``ash -c x.yaml``). Each program in the text is read as
    the CLI reads it, so a subject that follows options is a subject."""

    def runs_with_no_subject(command: str) -> bool:
        for run in _runs(command):
            if run.command is None and run.options:
                return True
            if run.command == "scan" and _scan_subject(run.after, subjects) is None:
                return True
        return False

    return runs_with_no_subject


_NO_SUBJECT = _no_subject_command(_SCAN_SUBJECTS)
#: A fenced line that is only the program, which runs the scan with no subject. In
#: prose ``ash`` is the program's name, not a command to type.
_BARE_PROGRAM = re.compile(rf"^\s*(?:\$\s+)?(?:uv run\s+)?{_PROGRAM.pattern}\s*$")
#: The top-level commands that moved, as the command word read after the root's
#: options.
_MOVED_COMMAND = re.compile(r"report|merge|inspect|build-image")
#: Top-level names that are no command, as that word. ``ash diff`` and ``ash trend``
#: live under ``ash results`` and never had a top-level spelling, so the CLI answers
#: each with its usage error ("No such command"): a page that gives one names a command
#: that does not exist, which is worse than a spelling that only warns.
_NOT_A_COMMAND = re.compile(r"diff|trend")
#: The option ``ash scan`` and each of its subjects deprecate for ``--only-scanners``
#: and ``--add-scanners`` (cli/scan.py prints "DeprecationWarning: --scanners (and
#: ASH_SCANNERS) is deprecated"), as ``--scanners X`` or ``--scanners=X``. Neither
#: replacement matches it. No other ASH command takes the option, so it is a
#: deprecated spelling only where its command is a scan: Trivy has an option of the
#: same name.
_SCANNERS_OPTION = re.compile(r"(?<![\w-])--scanners(?![\w-])")
#: What ends one command on a shell line and starts the next.
_COMMAND_SEPARATOR = re.compile(r"&&|\|\||[;|]")
#: A help request never warns for the command it is given to, whatever that command is.
_HELP = re.compile(r"(?<!\S)--help(?=\s|$)")
_INLINE_CODE = re.compile(r"`([^`\n]+)`")

#: The markdown under the package that is a dated record, not documentation a reader
#: is sent to, and the gitignored copy of a docs page the wheel build writes; the
#: docs checks leave out the same two (scripts/verify_docs_freshness.py).
_NOT_DOCUMENTATION = (
    "plugin_modules/ash_ferret_plugins/spec/",
    "assets/genai-steering-guide.md",
)


def _part_is_legacy(part: str, fenced: bool) -> bool:
    """Whether *part*, a text with no command separator, runs a spelling that warns, or
    names a top-level command that does not exist. ``_is_legacy`` says what is read.
    """
    runs = _runs(part)
    if any(run.command and _NOT_A_COMMAND.fullmatch(run.command) for run in runs):
        return True
    if _HELP.search(part):
        return False
    if _NO_SUBJECT(part) or (fenced and _BARE_PROGRAM.search(part)):
        return True
    for run in runs:
        if run.command and _MOVED_COMMAND.fullmatch(run.command):
            return True
        if run.command == "scan":
            subject = _scan_subject(run.after, _SCAN_SUBJECTS)
            if subject == "fs" and "--source-dir" in run.rest:
                return True
            if _SCANNERS_OPTION.search(run.rest):
                return True
    return False


def _is_legacy(command: str, fenced: bool = False) -> bool:
    """Whether *command*, as a reader is shown it, runs a spelling that warns, or names
    a top-level command that does not exist.

    A line can run several commands, and each is judged on its own, as the CLI reads
    it: the root's options and their values come first, then the command, and after
    ``scan`` the scan's options and values, then the subject. A program is any name
    ``pyproject.toml`` installs, given by its path or not. The ``--scanners`` of
    ``ash scan fs . && trivy fs --scanners vuln .`` is Trivy's, and the
    ``--source-dir`` of ``ash scan fs . && ash config validate --source-dir .`` is not
    the scan's.

    A help request never warns for the command it is given to, whatever that command
    is, and neither does an option that only answers, such as ``--version``. Another
    command on the same line is judged as if it stood alone. ``ash diff`` and
    ``ash trend`` are flagged even beside ``--help``: the CLI refuses the word whatever
    follows it. A scan with no subject warns, with options or without, and so does a
    bare root with an option. A scan with ``--workspace`` and no subject warns too,
    naming ``ash scan workspace``, and so does ``--scanners`` on any scan, which
    ``--only-scanners`` and ``--add-scanners`` replace. The program alone is the bare
    scan only as a line of a fenced block.
    """
    return any(
        _part_is_legacy(part, fenced) for part in _COMMAND_SEPARATOR.split(command)
    )


#: A line that opens or closes a fenced block: three or more backticks, or three or more
#: tildes, after any indentation.
_FENCE_LINE = re.compile(r"\s*(`{3,}|~{3,})")


def _inline_spans(lines: list[tuple[int, str]]) -> Iterator[tuple[int, str, bool]]:
    """(line number, text, False) of each inline code span in a paragraph, given as
    (line number, text) pairs. The lines are read as one, joined with a space, so a
    span that wraps onto the next line is whole; each is numbered by the line its
    opening backtick is on."""
    text = " ".join(line for _, line in lines)
    starts: list[int] = []
    offset = 0
    for _, line in lines:
        starts.append(offset)
        offset += len(line) + 1
    for span in _INLINE_CODE.finditer(text):
        index = sum(start <= span.start() for start in starts) - 1
        yield lines[index][0], span[1], False


def _commands(markdown: str):
    """(line number, text, fenced) of each command a reader of *markdown* is shown:
    every line of a fenced block that is not a comment, and every inline code span. A
    block opens on a line that starts, after its indentation, with three backticks or
    three tildes, and closes on a line of the same character that is at least as long,
    so a backtick line inside a tilde block is content. A span with no option counts
    too: ``to run a scan, use `ash scan``` is a command to type even though it passes
    nothing. The consecutive lines of prose are one paragraph, read as one line, so a
    span that wraps is whole. A fenced line that ends in a backslash goes on in the
    next one, and the lines are one command, numbered from its first."""
    fence = ""  # the fence that opened the block being read, empty outside one
    held: list[str] = []  # the lines of a command that goes on, without their backslash
    first = 0
    paragraph: list[tuple[int, str]] = []  # the lines of prose being read
    for number, line in enumerate(markdown.splitlines(), start=1):
        marker = _FENCE_LINE.match(line)
        if fence:
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence):
                fence = ""
                if held:  # the block ends in the middle of a command
                    yield first, " ".join(held), True
                    held = []
                continue
            if not held:
                if line.lstrip().startswith("#"):
                    continue
                first = number
            if line.rstrip().endswith("\\"):
                held.append(line.rstrip()[:-1].strip())
                continue
            yield first, " ".join([*held, line.strip()]), True
            held = []
        elif marker:
            yield from _inline_spans(paragraph)
            paragraph = []
            fence = marker[1]
        elif line.strip():
            paragraph.append((number, line.strip()))
        else:
            yield from _inline_spans(paragraph)
            paragraph = []
    if held:
        yield first, " ".join(held), True
    yield from _inline_spans(paragraph)


def _legacy_commands(markdown: str) -> list[tuple[int, str]]:
    """(line number, text) of each command in *markdown* that runs a spelling
    that warns."""
    return [
        (number, command)
        for number, command, fenced in _commands(markdown)
        if _is_legacy(command, fenced)
    ]


def test_the_markdown_the_package_ships_shows_no_legacy_spelling_in_a_command():
    package = Path(automated_security_helper.__file__).parent
    pages = [
        page
        for page in sorted(package.rglob("*.md"))
        if not page.relative_to(package).as_posix().startswith(_NOT_DOCUMENTATION)
    ]
    assert pages, "no markdown found under the package"

    found = [
        f"{page.relative_to(package).as_posix()}:{number}: {command}"
        for page in pages
        for number, command in _legacy_commands(page.read_text(encoding="utf-8"))
    ]

    assert found == [], "\n".join(found)


@pytest.mark.parametrize(
    ("command", "legacy"),
    [
        ("uv run ash --scanners trivy-repo", True),
        ("ash scan --ash-plugin-modules x", True),
        ("uv run ash scan fs src --source-dir src", True),
        ("ash report --format text", True),
        # ``ash diff`` and ``ash trend`` were never top-level commands: each is a usage
        # error, with or without a program path, ``ashv3`` or a help request.
        ("ash diff before.json after.json", True),
        ("ash trend", True),
        ("uv run ashv3 diff before.json after.json", True),
        ("./ash trend runs/a.json runs/b.json", True),
        ("ash diff --help", True),
        # No subject, a short option on the bare root, and a word that is no subject.
        ("ash scan", True),
        ("ash -c x.yaml", True),
        ("uv run ash -c x.yaml --mode container", True),
        ("ash scan nosuchsubject src", True),
        # A deprecated option on a subject still warns.
        ("ash scan fs --mode container --source-dir src", True),
        # --scanners is deprecated on every scan, as ``--scanners X`` and
        # ``--scanners=X``: --only-scanners and --add-scanners replace it.
        ("uv run ash scan fs /path/to/project --scanners trivy-repo", True),
        ("ash scan fs . --scanners=trivy-repo", True),
        ("ash scan workspace ws.code-workspace --scanners detect-secrets", True),
        ("./ash scan fs . --mode container --scanners bandit,semgrep", True),
        # A workspace scan with no subject warns, and names the subject it moved to.
        ("ash scan --workspace ws.yaml", True),
        ("ash --workspace ws.yaml", True),
        ("ash --workspace=ws.yaml --mode container", True),
        ("uv run ash scan --workspace ws.code-workspace --dry-run", True),
        ("ash scan fs --ash-plugin-modules x", False),
        # The options that replace --scanners, a help request, and another program's
        # option of the same name (Trivy's), alone or on a line that runs a scan first.
        ("uv run ash scan fs /path/to/project --only-scanners trivy-repo", False),
        ("ash scan fs . --add-scanners=trivy-repo", False),
        ("ash scan fs . --exclude-scanners trivy-repo", False),
        ("ash scan fs --scanners trivy-repo --help", False),
        ("trivy fs --scanners vuln,secret .", False),
        ("ash scan fs . && trivy fs --scanners vuln .", False),
        ("ash config get --source-dir src", False),
        ("ash --version", False),
        ("ash --install-completion", False),
        ("ash --show-completion", False),
        ("uv run ash plugin list --ash-plugin-modules x", False),
        # The workspace subject, with its own options, and a help request, which never
        # warns, on any spelling.
        ("ash scan workspace ws.code-workspace --dry-run", False),
        ("uv run ash scan workspace ws.code-workspace --allow-missing-projects", False),
        ("ash scan --help", False),
        ("ash scan --workspace --help", False),
        ("ash --help", False),
        ("ash report --help", False),
        # The two commands where they live, and words that only look like the program or
        # the command.
        ("ash results diff before.json after.json", False),
        ("ash results trend runs/a.json runs/b.json", False),
        ("ash results diff --help", False),
        ("bash diff before after", False),
        ("ash difference", False),
        # Every program the package installs runs the CLI: each is read as ``ash`` is.
        ("automated-security-helper scan --source-dir .", True),
        ("automated-security-helper report", True),
        ("agentic-security-harness diff a.json b.json", True),
        ("agentic-security-harness scan --mode container", True),
        # A program given by its path is the program.
        ("/usr/local/bin/ash report", True),
        ("/usr/local/bin/ash diff a.json b.json", True),
        # The name of the package to install, of its repository in a clone url and of
        # the directory a project is run from is no command.
        ("pip install automated-security-helper", False),
        ("git clone https://github.com/awslabs/automated-security-helper.git", False),
        ("uv run --project ~/src/automated-security-helper ash scan fs .", False),
        # The root's options and their values come before the command, and a scan's
        # before its subject. Options with no command, or no subject, are the scan with
        # no subject.
        ("ash --output-dir out scan fs .", False),
        ("ash scan --mode local fs src", False),
        ("ash --output-dir out report", True),
        ("ash --mode container", True),
        ("ash scan --mode local", True),
        # Each command of a line is judged on its own: the ``--source-dir`` of
        # ``config validate`` is not the scan's, whichever comes first, and a help
        # request excuses only the command it is given to.
        ("ash scan fs . && ash config validate --source-dir .", False),
        ("ash config validate --source-dir . && ash scan fs .", False),
        ("ash scan fs . --scanners bandit && ash scan fs --help", True),
        ("ash scan fs . && ash config get --source-dir src", False),
        # A quote or a parenthesis at either end of a word is not part of the word.
        ('alias s="ash scan"', True),
        ("echo $(ash --version)", False),
        ('echo "ash scan fs ."', False),
        # Every subject the scan group has is one a page may name.
        *[(f"ash scan {subject} src", False) for subject in _SCAN_SUBJECTS],
    ],
)
def test_the_markdown_check_tells_a_legacy_command_from_a_noun_one(command, legacy):
    """The check's own controls: it flags each kind of old spelling, and passes the
    noun forms and the commands whose ``--source-dir`` or ``--scanners`` is their own
    option. It reads a command as the CLI does: under every name the package installs,
    given by its path, with the root's options before the command and a scan's
    before its subject, and one command of a line at a time."""
    assert _is_legacy(command) is legacy


def test_the_markdown_check_reads_each_console_script_as_it_reads_ash():
    """``pyproject.toml`` installs the CLI under several names and a page may type
    any of them, so each is flagged for the spellings ``ash`` is flagged for and passed
    for the commands that do not warn. The names are read from its
    ``[project.scripts]``, and the first assertion fails an empty read."""
    assert "ash" in _PROGRAMS, sorted(_PROGRAMS)

    for name in sorted(_PROGRAMS):
        for command in (f"{name} report", f"{name} scan --source-dir ."):
            assert _is_legacy(command), command
        for command in (f"{name} results report", f"{name} scan fs ."):
            assert not _is_legacy(command), command


_FENCE = "`" * 3


def _fenced(*lines: str) -> str:
    """A markdown snippet that holds *lines* as one fenced block."""
    return "\n".join([f"{_FENCE}console", *lines, _FENCE])


@pytest.mark.parametrize(
    ("markdown", "flagged"),
    [
        pytest.param(
            _fenced("uv run ash \\", "    --mode container"),
            [(2, "uv run ash --mode container")],
            id="a-bare-root-continued-onto-its-option",
        ),
        pytest.param(
            _fenced("uv run ash scan fs . \\", "    --source-dir src"),
            [(2, "uv run ash scan fs . --source-dir src")],
            id="a-deprecated-option-on-the-continuation-line",
        ),
        pytest.param(
            _fenced("uv run ash scan fs . \\", "    --only-scanners bandit"),
            [],
            id="a-continued-scan-fs-with-its-own-options",
        ),
        pytest.param(
            _fenced("uv run ash scan fs . \\", "    --scanners bandit"),
            [(2, "uv run ash scan fs . --scanners bandit")],
            id="the-scanners-option-on-the-continuation-line",
        ),
        pytest.param(
            _fenced("uv run ash scan fs . --scanners bandit"),
            [(2, "uv run ash scan fs . --scanners bandit")],
            id="the-scanners-option-in-a-fenced-line",
        ),
        pytest.param(
            _fenced("uv run ash scan fs . --scanners=bandit"),
            [(2, "uv run ash scan fs . --scanners=bandit")],
            id="the-scanners-option-with-an-equals-sign-in-a-fenced-line",
        ),
        pytest.param(
            "Narrow it with `ash scan fs . --scanners bandit`.",
            [(1, "ash scan fs . --scanners bandit")],
            id="the-scanners-option-inline",
        ),
        pytest.param(
            "Narrow it with `ash scan fs . --scanners=bandit`.",
            [(1, "ash scan fs . --scanners=bandit")],
            id="the-scanners-option-with-an-equals-sign-inline",
        ),
        pytest.param(
            _fenced("trivy fs --scanners vuln,secret ."),
            [],
            id="another-programs-scanners-option",
        ),
        pytest.param(
            "Use `--only-scanners` where you wrote `--scanners`.",
            [],
            id="the-option-named-in-prose",
        ),
        pytest.param(
            _fenced("ash diff before.json after.json"),
            [(2, "ash diff before.json after.json")],
            id="a-top-level-diff-in-a-fenced-line",
        ),
        pytest.param(
            _fenced("$ ./ash trend runs/a.json runs/b.json"),
            [(2, "$ ./ash trend runs/a.json runs/b.json")],
            id="a-top-level-trend-with-the-wrapper-path",
        ),
        pytest.param(
            "Compare two scans with `ashv3 diff before.json after.json`.",
            [(1, "ashv3 diff before.json after.json")],
            id="a-top-level-diff-inline",
        ),
        pytest.param(
            _fenced("ash results diff before.json after.json"),
            [],
            id="diff-under-results",
        ),
        pytest.param(
            _fenced("ash scan \\", "    --workspace ws.yaml"),
            [(2, "ash scan --workspace ws.yaml")],
            id="a-workspace-scan-with-no-subject-continued",
        ),
        pytest.param(
            _fenced("ash scan workspace ws.yaml \\", "    --dry-run"),
            [],
            id="a-workspace-subject-continued",
        ),
        pytest.param(
            _fenced("uv run ash scan \\"),
            [(2, "uv run ash scan")],
            id="a-continuation-at-the-end-of-the-block",
        ),
        pytest.param(
            _fenced("uv run ash"), [(2, "uv run ash")], id="the-program-alone"
        ),
        pytest.param(
            _fenced("$ ash"), [(2, "$ ash")], id="the-program-alone-after-a-prompt"
        ),
        pytest.param(_fenced("which ash"), [], id="the-program-as-an-argument"),
        pytest.param("Run `ash` to scan.", [], id="the-program-named-in-prose"),
        pytest.param(_fenced("# ash scan"), [], id="a-comment"),
        pytest.param(
            "~~~console\nash report\n~~~",
            [(2, "ash report")],
            id="a-tilde-fence",
        ),
        pytest.param(
            "Run `ash scan\n--source-dir .` to scan it.",
            [(1, "ash scan --source-dir .")],
            id="a-span-wrapped-across-two-lines",
        ),
        pytest.param(
            "Run `ash scan\nfs .` and then `ash report`.",
            [(2, "ash report")],
            id="the-span-after-a-wrapped-one",
        ),
    ],
)
def test_the_markdown_check_reads_a_command_as_its_reader_does(markdown, flagged):
    """A command that goes on after a backslash is one command, and the program on
    a line by itself is the bare scan in a fenced block only. A fence of tildes opens a
    block as one of backticks does, and a span that wraps onto the next line is one
    span, numbered by the line its opening backtick is on."""
    assert _legacy_commands(markdown) == flagged


@pytest.mark.parametrize("name", ["diff", "trend"])
def test_a_top_level_diff_or_trend_is_a_usage_error(name):
    """The premise of ``_NOT_A_COMMAND``: ``ash diff`` and ``ash trend`` are no
    commands, they live under ``ash results``, and ASH answers each top-level word with
    its usage-error code, so a page that gives one sends its reader to a failure, which
    is worse than a spelling that only warns."""
    from automated_security_helper.core.enums import AshExitCode

    root = typer.main.get_command(app)
    assert name not in root.commands
    assert name in root.commands["results"].commands

    result = _invoke([name, "before.json", "after.json"])

    assert result.exit_code == AshExitCode.USAGE_ERROR, result.output
    assert f"No such command '{name}'" in _one_line(result.output), result.output


def test_the_subjects_the_markdown_check_admits_are_the_scan_groups():
    """They are read from the CLI, not listed in this file."""
    group = typer.main.get_command(app).commands["scan"]

    assert _SCAN_SUBJECTS == tuple(group.commands)
    assert "fs" in _SCAN_SUBJECTS


def test_a_subject_the_scan_group_gains_is_admitted_once_it_has_it():
    command = "ash scan workspace ."

    assert _no_subject_command(("fs",))(command)
    assert not _no_subject_command(("fs", "workspace"))(command)
