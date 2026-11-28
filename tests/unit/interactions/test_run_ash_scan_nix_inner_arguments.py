# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Nix mode builds the inner scan's command line from the call's own options.

``_run_nix_mode`` handed ``run_ash_nix`` no arguments, so the inner scan was built
from this process's ``sys.argv``. A library caller's
``run_ash_scan(mode=RunMode.nix, source_dir=..., scanners=...)`` then ran the
scan the host program was started with (its directory, its scanner set, its
output directory) and read that run's results back as the call's own. The
inner command line is now built from the ``ScanOptions`` of the call, which is
also why ``--cli-json-input`` never reaches the inner scan: its document was
read into those options already, and the shell's standard input is empty.

The Nix launcher is replaced by a recorder, so no shell is ever started.
"""

from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace
from typing import Any, Dict
from unittest.mock import MagicMock

import pytest

from automated_security_helper.core.enums import (
    AshLogLevel,
    ExecutionPhase,
    ExecutionStrategy,
    ExportFormat,
    RunMode,
)
from automated_security_helper.interactions import run_ash_nix
from automated_security_helper.interactions import run_ash_scan as ras
from automated_security_helper.utils.subprocess_utils import create_completed_process

pytestmark = pytest.mark.unit


@pytest.fixture
def launched(monkeypatch) -> Dict[str, Any]:
    """What _run_nix_mode hands the Nix launcher; nothing is started.

    Two seams of ``run_ash_scan`` are replaced together: ``run_ash_nix``, the
    runner, by a recorder, and ``nix_preflight``, the refusals asked before the
    previous run's output is cleared, by a no-op. The preflight is asked whatever
    the runner is, so a recorder alone would be refused on a host without `nix`
    before it was reached; replacing it here says, in one place, that these runs
    stand in for a host that has it.
    """
    seen: Dict[str, Any] = {}

    def fake_run_ash_nix(**kwargs):
        seen.update(kwargs)
        return create_completed_process(args=[], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(ras, "run_ash_nix", fake_run_ash_nix)
    monkeypatch.setattr(ras, "nix_preflight", lambda: None)
    monkeypatch.setattr(ras, "sweep_leftovers_before_run", lambda runner: [])
    monkeypatch.setattr(ras, "sweep_env_dirs", lambda *_args, **_kwargs: [])
    return seen


def _after_flag(argv, flag):
    return [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == flag]


def _run(tmp_path, **options):
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    opts = ras.ScanOptions(
        source_dir=src,
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        progress=False,
        show_summary=False,
        **options,
    )
    # No results file is written by the recorder, so the read-back exits 1. Any
    # other code is a run that ended for another reason, after (or before) the
    # command was recorded.
    with pytest.raises(SystemExit) as exited:
        ras._run_nix_mode(opts, MagicMock())
    assert exited.value.code == 1
    return opts


def test_a_library_callers_options_reach_the_inner_scan_not_the_host_programs_argv(
    launched, tmp_path, monkeypatch
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["host-program", "serve", "--source-dir", "/elsewhere", "--scanners", "grype"],
    )

    opts = _run(tmp_path, scanners=["bandit"], config_overrides=["global_settings.x=1"])

    argv = launched.get("argv")
    assert argv is not None, "the inner scan was built from the process's argv"
    assert argv[:3] == ["scan", "fs", str(opts.source_dir)]
    assert "--source-dir" not in argv
    assert _after_flag(argv, "--output-dir") == [str(opts.output_dir)]
    assert _after_flag(argv, "--only-scanners") == ["bandit"]
    assert _after_flag(argv, "--add-scanners") == []
    assert _after_flag(argv, "--scanners") == []
    assert _after_flag(argv, "--config-overrides") == ["global_settings.x=1"]
    assert "/elsewhere" not in argv
    assert "grype" not in argv
    assert "serve" not in argv
    assert launched["outer_run_id"] is not None


def test_a_json_input_flag_on_the_command_line_does_not_reach_the_inner_scan(
    launched, tmp_path, monkeypatch
):
    """The document was read into the options already; the shell's standard
    input is empty, so a forwarded ``--cli-json-input -`` made the inner scan
    read an empty document and refuse."""
    monkeypatch.setattr(sys, "argv", ["ash", "scan", "--cli-json-input", "-"])

    _run(tmp_path)

    argv = launched.get("argv")
    assert argv is not None
    assert "--cli-json-input" not in argv
    assert "-" not in argv


def _every_option_set(tmp_path):
    return ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        config=str(tmp_path / "ash.yaml"),
        config_overrides=["a=1", "b=2"],
        scanners=["bandit", "semgrep"],
        exclude_scanners=["grype"],
        ash_plugin_modules=["my.plugins"],
        output_formats=[ExportFormat.SARIF],
        phases=[ExecutionPhase.SCAN],
        strategy=ExecutionStrategy.SEQUENTIAL,
        offline=True,
        offline_semgrep_rulesets="p/custom",
        progress=False,
        color=False,
        show_summary=False,
        quiet=True,
        verbose=True,
        debug=True,
        simple=True,
        cleanup=True,
        inspect=True,
        python_based_plugins_only=True,
        ignore_suppressions=True,
        log_level=AshLogLevel.DEBUG,
        fail_on_findings=False,
        fail_on_incomplete_scanners=True,
        min_severity="high",
        changed_files_only=True,
        base_ref="origin/trunk",
        existing_results=str(tmp_path / "out" / "ash_aggregated_results.json"),
        shard_index=1,
        shard_count=4,
    )


def _as_the_command_reads_it(value):
    """A parsed value as plain data: an enum member as its value, a tuple as a list."""
    if isinstance(value, (list, tuple)):
        return [_as_the_command_reads_it(item) for item in value]
    return getattr(value, "value", value)


def test_the_scan_cli_reads_every_forwarded_option_as_the_builder_spells_it(
    tmp_path, monkeypatch
):
    """The spelling test below compares the builder with strings typed into the
    test. This one hands the same command line to the scan command itself, the one
    the inner scan runs, so a renamed flag, a missing ``--no-*`` partner or a value
    spelled another way is an error here and not a Nix run that fails inside the
    shell. The flags given together (``--quiet --verbose --debug``) are accepted by
    the parse; what the scan makes of them is its own."""
    import typer

    from automated_security_helper.cli.main import app

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    for name in ("ASH_SCANNERS", "ASH_ONLY_SCANNERS", "ASH_ADD_SCANNERS"):
        monkeypatch.delenv(name, raising=False)
    opts = _every_option_set(tmp_path)
    argv = ras._nix_inner_argv(opts)

    scan = typer.main.get_command(app).commands["scan"].commands["fs"]
    assert argv[:2] == ["scan", "fs"]
    parsed = scan.make_context("fs", argv[2:], resilient_parsing=False).params

    def read(name):
        return _as_the_command_reads_it(parsed[name])

    assert read("path") == str(opts.source_dir)
    assert read("output_dir") == str(opts.output_dir)
    assert read("config") == opts.config
    assert read("config_overrides") == ["a=1", "b=2"]
    # The legacy list crosses as the replacing flag: the host config names no
    # default_scanners edit (the file does not exist, which reads as none).
    assert read("only_scanners") == ["bandit", "semgrep"]
    assert not read("add_scanners")
    assert not read("scanners")
    assert read("exclude_scanners") == ["grype"]
    assert read("ash_plugin_modules") == ["my.plugins"]
    assert read("output_formats") == [ExportFormat.SARIF.value]
    assert read("phases") == [ExecutionPhase.SCAN.value]
    assert read("strategy") == ExecutionStrategy.SEQUENTIAL.value
    assert read("log_level") == AshLogLevel.DEBUG.value
    assert read("offline_semgrep_rulesets") == "p/custom"
    assert str(read("min_severity")).lower() == "high"
    assert read("base_ref") == "origin/trunk"
    assert read("shard_index") == 1
    assert read("shard_count") == 4
    for flag, given in {
        "offline": True,
        "progress": False,
        "color": False,
        "show_summary": False,
        "quiet": True,
        "verbose": True,
        "debug": True,
        "simple": True,
        "cleanup": True,
        "inspect": True,
        "python_based_plugins_only": True,
        "ignore_suppressions": True,
        "fail_on_findings": False,
        "fail_on_incomplete_scanners": True,
        "changed_files_only": True,
        "use_existing": True,
    }.items():
        assert read(flag) is given, (flag, read(flag))


def test_every_forwarded_option_is_spelled_as_the_scan_cli_reads_it(tmp_path):
    opts = _every_option_set(tmp_path)

    argv = ras._nix_inner_argv(opts)

    assert argv[:3] == ["scan", "fs", str(opts.source_dir)]
    assert _after_flag(argv, "--output-dir") == [str(opts.output_dir)]
    assert _after_flag(argv, "--config") == [str(tmp_path / "ash.yaml")]
    assert _after_flag(argv, "--config-overrides") == ["a=1", "b=2"]
    assert _after_flag(argv, "--only-scanners") == ["bandit", "semgrep"]
    assert _after_flag(argv, "--add-scanners") == []
    assert _after_flag(argv, "--scanners") == []
    assert _after_flag(argv, "--exclude-scanners") == ["grype"]
    assert _after_flag(argv, "--ash-plugin-modules") == ["my.plugins"]
    assert _after_flag(argv, "--output-formats") == [ExportFormat.SARIF.value]
    assert _after_flag(argv, "--phases") == [ExecutionPhase.SCAN.value]
    assert _after_flag(argv, "--strategy") == [ExecutionStrategy.SEQUENTIAL.value]
    assert _after_flag(argv, "--log-level") == [AshLogLevel.DEBUG.value]
    assert _after_flag(argv, "--offline-semgrep-rulesets") == ["p/custom"]
    assert _after_flag(argv, "--min-severity") == ["high"]
    assert _after_flag(argv, "--base-ref") == ["origin/trunk"]
    assert _after_flag(argv, "--shard-index") == ["1"]
    assert _after_flag(argv, "--shard-count") == ["4"]
    for flag in (
        "--offline",
        "--no-progress",
        "--no-color",
        "--no-show-summary",
        "--quiet",
        "--verbose",
        "--debug",
        "--simple",
        "--cleanup",
        "--inspect",
        "--python-based-plugins-only",
        "--ignore-suppressions",
        "--no-fail-on-findings",
        "--fail-on-incomplete-scanners",
        "--changed-files-only",
        "--use-existing",
    ):
        assert argv.count(flag) == 1, (flag, argv)
    # Left to rewrite_mode_args, which appends the local mode once.
    assert "--mode" not in argv


def test_the_defaults_forward_only_the_directories_the_phases_and_the_strategy(
    tmp_path,
):
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", mode=RunMode.nix
    )

    argv = ras._nix_inner_argv(opts)

    assert argv[:5] == [
        "scan",
        "fs",
        str(opts.source_dir),
        "--output-dir",
        str(opts.output_dir),
    ]
    # The default strategy and the three default phases are spelled out; nothing
    # else is given a flag the CLI would read as a non-default.
    rest = argv[5:]
    assert _after_flag(rest, "--phases") == [
        ExecutionPhase.CONVERT.value,
        ExecutionPhase.SCAN.value,
        ExecutionPhase.REPORT.value,
    ]
    assert _after_flag(rest, "--strategy") == [ExecutionStrategy.PARALLEL.value]
    flags = [arg for arg in rest if arg.startswith("--")]
    assert set(flags) == {"--phases", "--strategy"}, rest


def test_a_config_the_cli_read_from_ash_config_is_not_forwarded_as_named(
    tmp_path, monkeypatch
):
    """The scan CLI fills ``--config`` from ``ASH_CONFIG`` when none is typed, and
    the shell keeps that variable, so the inner CLI reads it the same way. Forwarded
    as well, the command named a config the caller never named (install.md: with no
    ``--config``, the file ``ASH_CONFIG`` names is the config too). A config the
    caller did name is forwarded whatever the variable holds."""
    env_config = tmp_path / "env" / "ash.yaml"
    named_config = tmp_path / "cfg" / "ash.yaml"
    monkeypatch.setenv("ASH_CONFIG", str(env_config))

    def options(config):
        return ras.ScanOptions(
            source_dir=tmp_path / "src",
            output_dir=tmp_path / "out",
            mode=RunMode.nix,
            config=config,
        )

    assert "--config" not in ras._nix_inner_argv(options(str(env_config)))
    assert _after_flag(ras._nix_inner_argv(options(str(named_config))), "--config") == [
        str(named_config)
    ]


def test_a_host_without_nix_keeps_the_previous_runs_output(tmp_path, monkeypatch):
    """The refusal is asked before the previous run's output is cleared: a
    refused run starts no shell, so it must not delete the reports of one that
    did."""
    from automated_security_helper.interactions import run_ash_nix

    monkeypatch.delenv(run_ash_nix.ASH_IN_NIX_ENV_VAR, raising=False)
    monkeypatch.setattr(run_ash_nix, "find_executable", lambda _name: None)
    monkeypatch.setattr(ras, "sweep_leftovers_before_run", lambda runner: [])
    monkeypatch.setattr(ras, "sweep_env_dirs", lambda *_args, **_kwargs: [])
    src = tmp_path / "src"
    src.mkdir()
    out = tmp_path / "out"
    prior = out / "reports" / "ash.sarif"
    prior.parent.mkdir(parents=True)
    prior.write_text('{"runs": []}\n', encoding="utf-8")
    (out / "ash_aggregated_results.json").write_text("{}\n", encoding="utf-8")
    opts = ras.ScanOptions(
        source_dir=src,
        output_dir=out,
        mode=RunMode.nix,
        progress=False,
        show_summary=False,
    )

    with pytest.raises(SystemExit) as refused:
        ras._run_nix_mode(opts, MagicMock())

    assert refused.value.code == 1
    assert prior.exists(), "the previous run's report was cleared before the refusal"
    assert (out / "ash_aggregated_results.json").exists()


@pytest.mark.parametrize(
    "given, present, absent",
    [
        pytest.param(
            {"shard_index": 1}, "--shard-index", "--shard-count", id="index-alone"
        ),
        pytest.param(
            {"shard_count": 4}, "--shard-count", "--shard-index", id="count-alone"
        ),
    ],
)
def test_half_a_shard_pair_reaches_the_inner_scan_to_be_refused_there(
    launched, tmp_path, given, present, absent
):
    """ScanPhase is the one place that refuses an unusable pair, and it can
    refuse only what reaches it. Forwarding the pair only when both were set
    turned a caller's half pair into an unsharded whole scan."""
    _run(tmp_path, **given)

    argv = launched["argv"]
    assert present in argv
    assert absent not in argv


def test_a_whole_shard_pair_is_forwarded_as_before(launched, tmp_path):
    """Control."""
    _run(tmp_path, shard_index=1, shard_count=4)

    argv = launched["argv"]
    assert _after_flag(argv, "--shard-index") == ["1"]
    assert _after_flag(argv, "--shard-count") == ["4"]


def test_a_results_file_that_is_not_the_output_directorys_own_is_refused(
    launched, tmp_path
):
    """The inner command line can only say --use-existing, which reads the
    output directory's own file; a caller naming another file was handed that
    flag and had an earlier run's file read in place of its own. Refused with
    exit 3 before the previous run's output is cleared."""
    src = tmp_path / "src"
    src.mkdir()
    out = tmp_path / "out"
    prior = out / "reports" / "ash.sarif"
    prior.parent.mkdir(parents=True)
    prior.write_text('{"runs": []}\n', encoding="utf-8")
    elsewhere = tmp_path / "elsewhere" / "results.json"
    elsewhere.parent.mkdir()
    elsewhere.write_text("{}\n", encoding="utf-8")
    opts = ras.ScanOptions(
        source_dir=src,
        output_dir=out,
        mode=RunMode.nix,
        existing_results=str(elsewhere),
        progress=False,
        show_summary=False,
    )

    with pytest.raises(SystemExit) as refused:
        ras._run_nix_mode(opts, MagicMock())

    assert refused.value.code == 3
    assert "argv" not in launched, "the shell was entered for a file it cannot read"
    assert prior.exists(), "the previous run's report was cleared before the refusal"


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param(
            lambda out: str(out / "." / "ash_aggregated_results.json"), id="dot"
        ),
        # Relative to the working directory, as a command line names it.
        pytest.param(lambda out: "out/ash_aggregated_results.json", id="relative"),
        pytest.param(
            lambda out: str(
                out.parent / "elsewhere" / ".." / "out" / "ash_aggregated_results.json"
            ),
            id="dot-dot",
        ),
    ],
)
def test_the_output_directorys_own_results_file_is_forwarded_as_use_existing(
    launched, tmp_path, monkeypatch, spelling
):
    """Control: the file --use-existing resolves to, named by the caller through
    a `.` component, a path relative to the working directory, or a `..`
    component, is not refused (both sides are compared resolved) and reaches the
    inner scan as the flag."""
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=out,
        mode=RunMode.nix,
        existing_results=spelling(out),
        progress=False,
        show_summary=False,
    )

    ras._refuse_a_results_file_the_shell_cannot_be_handed(opts, MagicMock())

    assert "--use-existing" in ras._nix_inner_argv(opts)


# Every ScanOptions field is placed: forwarded by the builder, refused for the
# mode before the builder runs, or left off on purpose. A field added to
# ScanOptions lands in none of these sets and fails the test below, so it cannot
# silently never reach the scan inside the shell.
_FORWARDED = {
    "source_dir",
    "output_dir",
    "allow_missing_projects",
    "config",
    "config_overrides",
    "scanners",
    "exclude_scanners",
    "only_scanners",
    "add_scanners",
    "ash_plugin_modules",
    "output_formats",
    "phases",
    "strategy",
    "offline",
    "offline_semgrep_rulesets",
    "progress",
    "color",
    "show_summary",
    "quiet",
    "verbose",
    "debug",
    "simple",
    "cleanup",
    "inspect",
    "python_based_plugins_only",
    "ignore_suppressions",
    "log_level",
    "fail_on_findings",
    "fail_on_incomplete_scanners",
    "min_severity",
    "changed_files_only",
    "base_ref",
    "existing_results",
    "shard_index",
    "shard_count",
}
# Each refused field with a non-default value run_ash_scan is given below, so a
# field filed here is also shown to be refused: a name alone would let a field be
# listed as refused while the mode dropped it without a word.
_REFUSED_FOR_THE_MODE = {
    "config_base_gate": lambda _path: True,
    "baseline": "/elsewhere/baseline.json",
    "untrusted_config": True,
    "client_config_policy": object(),
    "remote_client": True,
    "severity_threshold_restriction": "HIGH",
    "keep_previous_results": True,
    "trusted_config_path": "/elsewhere/ash.yaml",
    # The precommit staged scope: no other mode reads it, so a scan in this
    # mode would silently cover the whole tree against what the caller asked.
    "staged": True,
    "staged_files": ["app.py"],
}
#: Each field the inner scan is not given, and why that loses nothing.
_NOT_FORWARDED_ON_PURPOSE = {
    "mode": "rewrite_mode_args appends the local mode",
    "baseline_data": "cached baseline bytes are not used in Nix mode",
    "workspace_plan": (
        "its definition is the argument of the workspace subject and its policy is "
        "forwarded as --workspace-config"
    ),
    "workspace_config_as_named": (
        "container mode's hand-over spelling; the shell shares this filesystem and "
        "gets the resolved path"
    ),
    "client_overrides": "who gave the options on this side; the inner scan has its own",
    "selection_origin": "who gave the options on this side; the inner scan has its own",
    "required_scanner_selection": (
        "container mode's image compatibility marker; the shell runs this install"
    ),
    "asset": (
        "an image asset is refused in every mode but local before the Nix run "
        "starts (run_ash_scan), and a filesystem asset names the source directory "
        "the inner scan is given anyway"
    ),
    "build": "container only; no shell reads it",
    "run": "container only; no shell reads it",
    "force": "container only; no shell reads it",
    "oci_runner": "container only; no shell reads it",
    "build_target": "container only; no shell reads it",
    "container_uid": "container only; no shell reads it",
    "container_gid": "container only; no shell reads it",
    "container_network": "container only; no shell reads it",
    "ash_revision_to_install": "container only; no shell reads it",
    "custom_containerfile": "container only; no shell reads it",
    "custom_build_arg": "container only; no shell reads it",
}


def test_every_scan_option_is_forwarded_refused_or_excluded_by_name():
    fields = set(ras.ScanOptions.model_fields)
    refused = set(_REFUSED_FOR_THE_MODE)
    left_off = set(_NOT_FORWARDED_ON_PURPOSE)

    unplaced = fields - _FORWARDED - refused - left_off
    assert not unplaced, (
        f"ScanOptions gained {sorted(unplaced)}; decide whether the Nix inner "
        "scan is given it, refuses it or leaves it out, and list it"
    )
    stale = (_FORWARDED | refused | left_off) - fields
    assert not stale, (
        f"the lists name fields ScanOptions no longer has: {sorted(stale)}"
    )
    assert not (_FORWARDED & refused)
    assert not (_FORWARDED & left_off)
    assert not (refused & left_off)
    assert all(_NOT_FORWARDED_ON_PURPOSE.values()), "a field left off needs its reason"


# Each forwarded field with a value that is not its default, and the other fields
# that value needs to be read at all (a base ref only travels with
# --changed-files-only). The field named in the key is the one that changes.
_VARIED = {
    "source_dir": ({}, "/other/src"),
    "output_dir": ({}, "/other/out"),
    "config": ({}, "/other/ash.yaml"),
    "config_overrides": ({}, ["a=1"]),
    "scanners": ({}, ["bandit"]),
    "exclude_scanners": ({}, ["grype"]),
    "only_scanners": ({}, ["bandit"]),
    "add_scanners": ({}, ["grype"]),
    "ash_plugin_modules": ({}, ["my.plugins"]),
    "output_formats": ({}, [ExportFormat.SARIF]),
    "phases": ({}, [ExecutionPhase.SCAN]),
    "strategy": ({}, ExecutionStrategy.SEQUENTIAL),
    "offline": ({}, True),
    "offline_semgrep_rulesets": ({}, "p/custom"),
    "progress": ({}, False),
    "color": ({}, False),
    "show_summary": ({}, False),
    "quiet": ({}, True),
    "verbose": ({}, True),
    "debug": ({}, True),
    "simple": ({}, True),
    "cleanup": ({}, True),
    "inspect": ({}, True),
    "python_based_plugins_only": ({}, True),
    "ignore_suppressions": ({}, True),
    "log_level": ({}, AshLogLevel.DEBUG),
    "fail_on_findings": ({}, False),
    "fail_on_incomplete_scanners": ({}, True),
    "min_severity": ({}, "high"),
    "changed_files_only": ({}, True),
    "base_ref": ({"changed_files_only": True}, "origin/trunk"),
    "existing_results": ({}, "/other/out/ash_aggregated_results.json"),
    "shard_index": ({}, 1),
    "shard_count": ({}, 4),
}


def test_the_values_varied_below_are_the_forwarded_fields_but_one():
    """allow_missing_projects travels only with a workspace plan, so it has a test
    of its own."""
    assert set(_VARIED) == _FORWARDED - {"allow_missing_projects"}


@pytest.mark.parametrize("name", sorted(_VARIED))
def test_setting_a_forwarded_field_changes_the_inner_command_line(
    tmp_path, monkeypatch, name
):
    """A field listed as forwarded that the builder never reads would pass the
    placement test above and still be lost. This runs the builder, so a read
    in a helper counts and a mention in a comment does not."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    needs, given = _VARIED[name]
    base = {
        "source_dir": tmp_path / "src",
        "output_dir": tmp_path / "out",
        "mode": RunMode.nix,
        **needs,
    }

    unchanged = ras._nix_inner_argv(ras.ScanOptions(**base))
    changed = ras._nix_inner_argv(ras.ScanOptions(**{**base, name: given}))

    assert changed != unchanged, f"{name} is forwarded and does not reach the argv"


def test_allow_missing_projects_reaches_the_inner_scan_of_a_workspace(tmp_path):
    plan = SimpleNamespace(
        workspace_file="/ws/ash-workspace.yaml",
        workspace_config_source="/ws/config.yaml",
    )
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", mode=RunMode.nix
    )
    # model_copy(update=) sets the field as given, without the model's checks,
    # which the stand-in plan would not pass.
    workspace = opts.model_copy(update={"workspace_plan": plan})
    tolerant = workspace.model_copy(update={"allow_missing_projects": True})

    argv = ras._nix_inner_argv(tolerant)

    assert argv[:3] == ["scan", "workspace", "/ws/ash-workspace.yaml"]
    assert "--workspace" not in argv, "the definition is the subject's argument"
    assert _after_flag(argv, "--workspace-config") == ["/ws/config.yaml"]
    assert "--allow-missing-projects" in argv
    assert "--source-dir" not in argv, "a workspace scan names no single directory"
    assert "--allow-missing-projects" not in ras._nix_inner_argv(workspace)


def test_a_workspace_definition_that_starts_with_a_dash_is_given_as_a_path(tmp_path):
    plan = SimpleNamespace(
        workspace_file="-team.code-workspace", workspace_config_source=None
    )
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", mode=RunMode.nix
    )

    argv = ras._nix_inner_argv(opts.model_copy(update={"workspace_plan": plan}))

    assert argv[:3] == ["scan", "workspace", "./-team.code-workspace"]
    assert "--workspace-config" not in argv


def test_the_workspace_subject_reads_every_option_the_inner_scan_is_given(
    tmp_path, monkeypatch
):
    """The test above spells the command line out; this one hands it to the command
    that runs inside the shell, so a flag the subject does not take is an error here
    and not a Nix run that fails inside the shell. The options of a directory scan that
    a workspace scan does not take are not given to it: no shard is set here, and the
    saved results, which are set, are left out of the command by the builder. The
    changed-files scope is given: the subject takes it and applies it to each project."""
    import typer

    from automated_security_helper.cli.main import app

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    for name in ("ASH_SCANNERS", "ASH_ONLY_SCANNERS", "ASH_ADD_SCANNERS"):
        monkeypatch.delenv(name, raising=False)
    plan = SimpleNamespace(
        workspace_file="/ws/dev.code-workspace",
        workspace_config_source="/ws/policy.yaml",
    )
    opts = _every_option_set(tmp_path).model_copy(
        update={
            "workspace_plan": plan,
            "allow_missing_projects": True,
            "shard_index": None,
            "shard_count": None,
        }
    )
    assert opts.existing_results, "saved results are set; the builder drops them"
    argv = ras._nix_inner_argv(opts)

    subject = typer.main.get_command(app).commands["scan"].commands["workspace"]
    assert argv[:3] == ["scan", "workspace", "/ws/dev.code-workspace"]
    assert "--use-existing" not in argv
    parsed = subject.make_context("workspace", argv[2:], resilient_parsing=False).params

    def read(name):
        return _as_the_command_reads_it(parsed[name])

    assert read("file") == "/ws/dev.code-workspace"
    assert read("workspace_config") == "/ws/policy.yaml"
    assert read("allow_missing_projects") is True
    assert read("output_dir") == str(opts.output_dir)
    assert read("config") == opts.config
    assert read("config_overrides") == ["a=1", "b=2"]
    assert read("only_scanners") == ["bandit", "semgrep"]
    assert not read("add_scanners")
    assert not read("scanners")
    assert read("exclude_scanners") == ["grype"]
    assert read("output_formats") == [ExportFormat.SARIF.value]
    assert read("strategy") == ExecutionStrategy.SEQUENTIAL.value
    assert read("quiet") is True
    assert read("fail_on_incomplete_scanners") is True
    assert read("changed_files_only") is True
    assert read("base_ref") == "origin/trunk"


def test_a_workspace_scan_in_nix_mode_gives_the_inner_scan_its_changed_files_scope(
    tmp_path,
):
    """``ash --workspace FILE --changed-files-only --mode nix`` scopes each project to
    the files its own repository changed, and the inner scan, the ``workspace``
    subject, is given the scope and reads it as the options ``fs`` reads: the command
    line carries the pair once, and the subject parses it to the same values."""
    import typer

    from automated_security_helper.cli.main import app

    plan = SimpleNamespace(
        workspace_file="/ws/dev.code-workspace", workspace_config_source=None
    )
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        changed_files_only=True,
        base_ref="origin/trunk",
    )
    argv = ras._nix_inner_argv(opts.model_copy(update={"workspace_plan": plan}))

    assert argv[:3] == ["scan", "workspace", "/ws/dev.code-workspace"]
    assert argv.count("--changed-files-only") == 1
    assert _after_flag(argv, "--base-ref") == ["origin/trunk"]
    subject = typer.main.get_command(app).commands["scan"].commands["workspace"]
    parsed = subject.make_context("workspace", argv[2:], resilient_parsing=False).params
    assert parsed["changed_files_only"] is True
    assert parsed["base_ref"] == "origin/trunk"


def test_a_workspace_scan_in_nix_mode_is_asked_to_read_no_saved_results(
    tmp_path, monkeypatch
):
    """``ash --workspace FILE --use-existing --mode nix`` is taken by the host, which
    hands the run the output directory's results file, and the scan inside the shell
    reads none: the workspace executor scans every project afresh. The ``workspace``
    subject declares no ``--use-existing``, so the option in the command would end the
    scan with a usage error. A directory scan is still given it."""
    import typer

    from automated_security_helper.cli.main import app

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_SCANNERS", raising=False)
    out = tmp_path / "out"
    plan = SimpleNamespace(
        workspace_file="/ws/dev.code-workspace", workspace_config_source=None
    )
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=out,
        mode=RunMode.nix,
        existing_results=str(out / "ash_aggregated_results.json"),
    )

    argv = ras._nix_inner_argv(opts.model_copy(update={"workspace_plan": plan}))

    assert argv[:3] == ["scan", "workspace", "/ws/dev.code-workspace"]
    assert "--use-existing" not in argv
    subject = typer.main.get_command(app).commands["scan"].commands["workspace"]
    parsed = subject.make_context("workspace", argv[2:], resilient_parsing=False).params
    assert parsed["file"] == "/ws/dev.code-workspace"
    assert "--use-existing" in ras._nix_inner_argv(opts), "the directory scan's control"


@pytest.fixture
def entered_shell(monkeypatch):
    """What run_ash_nix hands the process that starts the Nix shell; none starts."""
    seen: Dict[str, Any] = {}

    def record(cmd, env):
        seen["cmd"] = list(cmd)
        seen["env"] = env
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(run_ash_nix, "_enter_shell", record)
    monkeypatch.setattr(
        run_ash_nix, "find_executable", lambda _name: "/nonexistent/nix"
    )
    monkeypatch.delenv(run_ash_nix.ASH_IN_NIX_ENV_VAR, raising=False)
    return seen


def test_values_a_shell_would_split_reach_the_launcher_as_single_arguments(
    entered_shell, tmp_path
):
    """The inner command line is built from values a library caller supplies. It
    reaches the launcher as an argument list (the child is started without a
    shell), so a space, a quote, a ``$`` or a ``;`` in a path or an override stays
    inside its one argument."""
    awkward_dir = tmp_path / "dir with $HOME; `id` 'q' \"d\" café"
    awkward_override = "a=$(x); b='c d' > /dev/null"
    opts = ras.ScanOptions(
        source_dir=awkward_dir,
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        config_overrides=[awkward_override],
        scanners=["scanner with space"],
    )

    run_ash_nix.run_ash_nix(argv=ras._nix_inner_argv(opts))

    cmd = entered_shell["cmd"]
    for flag, value in (
        ("fs", str(awkward_dir)),
        ("--config-overrides", awkward_override),
        ("--only-scanners", "scanner with space"),
    ):
        assert cmd.count(value) == 1, (value, cmd)
        assert cmd[cmd.index(value) - 1] == flag, (flag, cmd)


@pytest.mark.parametrize(
    "override",
    [
        pytest.param("sandbox.mode=auto", id="sandbox"),
        pytest.param("honor_ignore_files=false", id="honor-ignore-files"),
        pytest.param("reporters.markdown.options.compact=true", id="compact-report"),
    ],
)
def test_options_the_cli_turns_into_overrides_reach_the_inner_scan_as_overrides(
    entered_shell, tmp_path, override
):
    """``--sandbox``, ``--honor-ignore-files``, ``--compact-report`` and
    ``--allow-stale-content-db`` are not fields of the options: the scan command
    folds each into ``--config-overrides`` before the call, in every mode. They
    reach the shell as that override."""
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        config_overrides=[override],
    )

    run_ash_nix.run_ash_nix(argv=ras._nix_inner_argv(opts))

    cmd = entered_shell["cmd"]
    assert _after_flag(cmd, "--config-overrides") == [override]


def test_the_in_tree_tools_variable_stays_in_the_shells_environment(
    entered_shell, monkeypatch, tmp_path
):
    """``--allow-in-tree-tools`` is carried by ASH_ALLOW_IN_TREE_TOOLS, set in this
    process by the scan command so that the processes it starts see the same
    answer. It is not one of the option variables removed for an argv-built scan."""
    from automated_security_helper.utils.subprocess_utils import (
        ALLOW_IN_TREE_TOOLS_ENV,
    )

    monkeypatch.setenv(ALLOW_IN_TREE_TOOLS_ENV, "1")
    opts = ras.ScanOptions(
        source_dir=tmp_path / "src", output_dir=tmp_path / "out", mode=RunMode.nix
    )

    run_ash_nix.run_ash_nix(argv=ras._nix_inner_argv(opts))

    allowed_in_tree = entered_shell["env"].get(ALLOW_IN_TREE_TOOLS_ENV)
    assert allowed_in_tree == "1"


@pytest.mark.parametrize(
    "option",
    [
        pytest.param({name: value}, id=name)
        for name, value in _REFUSED_FOR_THE_MODE.items()
    ],
)
def test_an_option_the_shell_cannot_be_given_is_refused_for_nix_mode(tmp_path, option):
    """The scan CLI has no flag for these, so a run in Nix mode dropped them
    without a word: a restriction dropped loosens the gate, a kept-results
    request dropped deletes what the caller asked to keep, a trusted config path
    dropped leaves its grants unread. Every field the placement test files as
    refused is run here, so none can be filed as refused and dropped."""
    with pytest.raises(ValueError) as refused:
        ras.run_ash_scan(
            source_dir=str(tmp_path / "src"),
            output_dir=str(tmp_path / "out"),
            mode=RunMode.nix,
            progress=False,
            show_summary=False,
            **option,
        )

    (name,) = option
    # The refusal's own opening, not any ValueError that names the option: a
    # validation error of the options model names it too, and so does a path of
    # tmp_path, which pytest builds from the first words of the test's name.
    assert str(refused.value).startswith(_refusal_opening(name, "nix")), refused.value


def _refusal_opening(name: str, mode: str) -> str:
    """How run_ash_scan words the refusal of *name* for a mode that re-executes ASH."""
    if name == "config_base_gate":
        return f"config_base_gate is applied only to a scan in local mode, not to mode={mode!r}"
    if name == "baseline":
        return "baseline is not supported with this scan scope"
    if name in ("staged", "staged_files"):
        return f"{name} is supported only with mode=precommit"
    return (
        f"{name} is applied only to a single-directory scan in local mode, "
        f"not to mode={mode!r}"
    )


# The refused fields container mode refuses as well: its runner has no parameter
# and builds no flag for them. Taken from the table above, so the values cannot
# drift from the ones the Nix cases use.
_ALSO_REFUSED_FOR_CONTAINER = (
    "baseline",
    "severity_threshold_restriction",
    "keep_previous_results",
    "trusted_config_path",
    "staged",
    "staged_files",
)


@pytest.mark.parametrize(
    "option",
    [
        pytest.param({name: _REFUSED_FOR_THE_MODE[name]}, id=name)
        for name in _ALSO_REFUSED_FOR_CONTAINER
    ],
)
def test_an_option_the_container_cannot_be_given_is_refused_for_container_mode(
    tmp_path, option
):
    """Container mode is the other mode that re-executes ASH, and its runner has
    no parameter and builds no flag for these three (``run_ash_container``'s
    signature and the inner command line it assembles), so a container run
    dropped them as silently as a Nix run did. The same refusal, before any
    runtime is looked for: the container arm of the loop, pinned on its own."""
    with pytest.raises(ValueError) as refused:
        ras.run_ash_scan(
            source_dir=str(tmp_path / "src"),
            output_dir=str(tmp_path / "out"),
            mode=RunMode.container,
            progress=False,
            show_summary=False,
            **option,
        )

    (name,) = option
    assert str(refused.value).startswith(_refusal_opening(name, "container")), (
        refused.value
    )


def test_the_missing_payload_message_names_what_ran():
    assert "Nix shell" in ras._no_workspace_payload_message(RunMode.nix)
    assert "container" in ras._no_workspace_payload_message(RunMode.container)
    assert "container" not in ras._no_workspace_payload_message(RunMode.nix)


def test_a_stand_in_runner_does_not_lift_the_refusal(tmp_path, monkeypatch):
    """The preflight is ``run_ash_scan``'s own seam, asked whatever stands in for
    the runner: a recorder in run_ash_nix's place that carries no check of its
    own is still refused on a host without `nix`, and never reached. Read off
    the runner instead (an attribute the real one carried), the check went with
    the runner, and a stand-in lifted it without saying so."""
    from automated_security_helper.interactions import run_ash_nix

    monkeypatch.delenv(run_ash_nix.ASH_IN_NIX_ENV_VAR, raising=False)
    monkeypatch.setattr(run_ash_nix, "find_executable", lambda _name: None)
    monkeypatch.setattr(ras, "sweep_leftovers_before_run", lambda runner: [])
    monkeypatch.setattr(ras, "sweep_env_dirs", lambda *_args, **_kwargs: [])
    reached: list = []

    def recorder(**kwargs):
        reached.append(kwargs)
        return create_completed_process(args=[], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(ras, "run_ash_nix", recorder)
    assert not hasattr(recorder, "preflight")
    src = tmp_path / "src"
    src.mkdir()
    opts = ras.ScanOptions(
        source_dir=src,
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        progress=False,
        show_summary=False,
    )

    with pytest.raises(SystemExit) as refused:
        ras._run_nix_mode(opts, MagicMock())

    assert refused.value.code == 1
    assert reached == [], "the stand-in runner was reached on a host without nix"


def test_the_seam_is_the_real_preflight_by_default():
    """Control for the test above: left alone, the seam is the runner module's
    own check, the one the entry point asks before clearing the previous run's
    output."""
    from automated_security_helper.interactions import run_ash_nix

    assert ras.nix_preflight is run_ash_nix.nix_executable_for_this_run


def test_the_distinct_selection_flags_cross_the_nix_boundary_distinctly(
    launched, tmp_path
):
    _run(tmp_path, only_scanners=["trivy"])
    only = launched["argv"]

    assert _after_flag(only, "--only-scanners") == ["trivy"]
    assert _after_flag(only, "--scanners") == []
    assert _after_flag(only, "--add-scanners") == []


def test_an_additive_flag_crosses_the_nix_boundary_as_an_addition(launched, tmp_path):
    _run(tmp_path, add_scanners=["trivy"], config=str(tmp_path / "ash.yaml"))
    argv = launched["argv"]

    assert _after_flag(argv, "--add-scanners") == ["trivy"]
    assert _after_flag(argv, "--only-scanners") == []
    assert _after_flag(argv, "--scanners") == []


def test_the_deprecated_scanners_list_crosses_the_nix_boundary_as_an_addition(
    launched, tmp_path
):
    """This process prints the deprecation line for ``--scanners`` (or
    ``ASH_SCANNERS``) once, so the list never crosses the shell as ``--scanners``.
    The host's ``default_scanners`` names scanners here, so the list adds to them,
    as a local run folds it, and it crosses as ``--add-scanners``."""
    config = tmp_path / "ash.yaml"
    config.write_text(
        "project_name: t\ndefault_scanners:\n  only: [bandit]\n", encoding="utf-8"
    )
    _run(tmp_path, scanners=["semgrep"], config=str(config))
    argv = launched["argv"]

    assert _after_flag(argv, "--add-scanners") == ["semgrep"]
    assert _after_flag(argv, "--scanners") == []
    assert _after_flag(argv, "--only-scanners") == []


def test_no_option_the_scan_subjects_deprecate_crosses_the_nix_boundary(
    tmp_path, monkeypatch
):
    """Each key in ``DEPRECATED_KEYS`` is an option its subject reads with a
    deprecation line, and the inner scan prints that line on this process's standard
    error. The flags are read from the subject commands, so a key added to the list is
    checked here without a change to this test, and none may be on the inner command
    line of either subject."""
    import typer

    from automated_security_helper.cli.main import app
    from automated_security_helper.cli.scan_group import DEPRECATED_KEYS

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    plan = SimpleNamespace(
        workspace_file="/ws/dev.code-workspace", workspace_config_source=None
    )
    every = _every_option_set(tmp_path)
    inner = {
        "fs": ras._nix_inner_argv(every),
        "workspace": ras._nix_inner_argv(
            every.model_copy(
                update={
                    "workspace_plan": plan,
                    "existing_results": None,
                    "shard_index": None,
                    "shard_count": None,
                }
            )
        ),
    }
    subjects = typer.main.get_command(app).commands["scan"].commands

    for name, argv in inner.items():
        assert argv[:2] == ["scan", name]
        deprecated = {
            flag
            for param in subjects[name].params
            if param.name in DEPRECATED_KEYS
            for flag in (*param.opts, *param.secondary_opts)
        }
        # The control: --scanners is among them, so an empty intersection is a command
        # line free of them and not a lookup that found none.
        assert "--scanners" in deprecated, (name, sorted(deprecated))
        assert not deprecated.intersection(argv), (name, argv)


def test_the_scan_inside_the_shell_prints_no_deprecation_line_for_a_scanner_list(
    tmp_path, monkeypatch
):
    """Nix mode runs two scans that share one standard error: this process, which
    prints the deprecation line for ``--scanners`` once, and the scan inside the shell,
    whose command line the builder makes. A list given to the shell as ``--scanners``
    would print it again. This runs the builder's command line through the scan CLI,
    as the shell does: no line is printed, and the scan selects what this process
    would. The control is the same command line with the list spelled ``--scanners``,
    which prints it, so the quiet run is a run that got as far as the line."""
    from typer.testing import CliRunner

    from automated_security_helper.cli import scan as scan_module
    from automated_security_helper.cli.main import app
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    for name in (
        "ASH_CONFIG",
        "ASH_SOURCE_DIR",
        "ASH_OUTPUT_DIR",
        "ASH_WORKSPACE",
        "ASH_WORKSPACE_CONFIG",
        "ASH_SCANNERS",
        "ASH_ONLY_SCANNERS",
        "ASH_ADD_SCANNERS",
        "ASH_EXCLUDE_SCANNERS",
        "ASH_EXCLUDED_SCANNERS",
        "ASH_MODE",
        "ASH_IN_CONTAINER",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "src"
    source.mkdir()
    reached: Dict[str, Any] = {}

    def fake_run_ash_scan(**kwargs):
        reached.update(kwargs)
        return AshAggregatedResults()

    monkeypatch.setattr(scan_module, "run_ash_scan", fake_run_ash_scan)

    def inner_scan(arguments):
        reached.clear()
        result = CliRunner().invoke(app, arguments)
        assert reached, f"the scan was not reached: {result.output}"
        return result.output, dict(reached)

    opts = ras.ScanOptions(
        source_dir=source,
        output_dir=tmp_path / "out",
        mode=RunMode.nix,
        scanners=["bandit"],
        progress=False,
        show_summary=False,
    )
    argv = ras._nix_inner_argv(opts)

    def deprecation_lines(output):
        return [
            line
            for line in output.splitlines()
            if line.startswith("Deprecated:") and "--scanners" in line
        ]

    control_output, _ = inner_scan(
        ["--scanners" if arg == "--only-scanners" else arg for arg in argv]
    )
    assert deprecation_lines(control_output), control_output

    output, given = inner_scan(argv)
    assert not deprecation_lines(output), output
    host = ras._selection_layers(opts, MagicMock())
    inner = ras._selection_layers(
        ras.ScanOptions(
            source_dir=source,
            output_dir=tmp_path / "out",
            mode=RunMode.local,
            scanners=given["scanners"],
            only_scanners=given["only_scanners"],
            add_scanners=given["add_scanners"],
        ),
        MagicMock(),
    )
    universe = ["bandit", "grype", "semgrep"]
    assert inner.fold(universe=universe).names == host.fold(universe=universe).names


def test_a_config_only_selection_sends_no_selection_flag_across_the_nix_boundary(
    launched, tmp_path
):
    _run(tmp_path, config=str(tmp_path / "ash.yaml"))
    argv = launched["argv"]

    for flag in ("--scanners", "--only-scanners", "--add-scanners"):
        assert _after_flag(argv, flag) == []
    assert _after_flag(argv, "--config") == [str(tmp_path / "ash.yaml")]


def test_the_config_overrides_that_select_cross_the_nix_boundary(launched, tmp_path):
    _run(tmp_path, config_overrides=["default_scanners.only=[bandit]"])

    assert _after_flag(launched["argv"], "--config-overrides") == [
        "default_scanners.only=[bandit]"
    ]
