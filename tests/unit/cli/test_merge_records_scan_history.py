# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""``ash merge`` records the merged run in its own output directory's history.

The gap these tests close (documented as excluded in
the scan-history hardening change): a sharded CI's only completed run is the
merged one, and the merge recorded nothing, so ``global_settings.history.enabled``
built no history there at all. The merge now records the way a scan does
(``cli/merge._record_merge_history``): the gate is the merge's config of record
(the shards' recorded config with ``--config-overrides`` applied), the owning
output directory is the merge's own ``--output-dir``, and one record per merge
is written under the merged report's own ``report_id``, so a re-merge of the
same shards replaces its record rather than appending a second run.

The history that ``--config`` writes is held to the merge's rule for it.
``enabled`` follows the shards, so a value that differs is named with the override
that applies it. ``keep_runs`` is the exception: what pruning deletes from the
merge's output directory is not a scanned tree's choice, so the merge keeps the
larger of the shards' value and the operator's own (the default of 50, or the one in
``--config``) unless ``--config-overrides`` names it. Those cells run from a
collector directory with no ``ASH_CONFIG``, so the operator's base is the defaults,
or the one file they pass.

The merge is driven through the CLI the way ``test_merge.TestMergeCli`` drives
it (plugin discovery narrowed to reporters whose dependency checks stay off the
network), so the record asserted on is the one a real merge writes after its
reports, not one written by calling the recorder directly.
"""

import json
from pathlib import Path
from typing import Sequence
from unittest.mock import MagicMock, patch

import pytest
import yaml
from typer.testing import CliRunner

from automated_security_helper.cli.merge import RESULTS_FILE_NAME
from automated_security_helper.config.ash_config import AshHistoryConfig
from automated_security_helper.utils import scan_history
from automated_security_helper.utils.log import ASH_LOGGER
from tests.unit.cli.merge_shard_support import (
    FINDINGS,
    SCANNERS,
    build_shards,
    write_shards,
)

pytestmark = pytest.mark.unit


def _invoke(args: Sequence[str]):
    """Run ``ash results merge`` with plugin discovery narrowed, as test_merge does."""
    from automated_security_helper.cli.main import app
    from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
        CsvReporter,
    )
    from automated_security_helper.plugin_modules.ash_builtin.reporters.sarif_reporter import (
        SarifReporter,
    )

    manager = MagicMock()
    manager.plugin_modules.return_value = [SarifReporter, CsvReporter]

    with (
        patch("automated_security_helper.cli.merge.ash_plugin_manager", manager),
        patch("automated_security_helper.cli.merge.load_plugins"),
    ):
        return CliRunner().invoke(app, ["results", "merge", *args])


def _shards_with_history(enabled: bool, keep_runs: int | None = None):
    """Shards whose recorded config says what the scans' config said about history."""
    shards = build_shards(3)
    for shard in shards:
        shard.ash_config.global_settings.history = (
            AshHistoryConfig(enabled=enabled)
            if keep_runs is None
            else AshHistoryConfig(enabled=enabled, keep_runs=keep_runs)
        )
    return shards


def _merge_args(shard_paths: Sequence[str], output_dir: Path) -> list[str]:
    args: list[str] = []
    for path in shard_paths:
        args += ["--results", path]
    return [*args, "--output-dir", str(output_dir), "--output-formats", "sarif"]


def test_a_merge_with_history_enabled_records_the_merged_run(tmp_path):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True))
    output_dir = tmp_path / "merged"

    result = _invoke(_merge_args(shard_paths, output_dir))

    # These shards carry actionable findings, so the merge's own verdict is 2;
    # recording happens when the merged results file is written, before it.
    assert result.exit_code == 2, result.output
    assert (output_dir / RESULTS_FILE_NAME).is_file()
    names = list(scan_history.record_names(output_dir))
    assert len(names) == 1, names
    record = scan_history.read_run_record(
        scan_history.history_dir(output_dir) / names[0]
    )
    assert record is not None

    # The record is the merged run's: its id is the merged report's own
    # (one entry per merge, not one per shard), orderable by the key
    # ``ash results trend`` sorts the series with, and its findings and coverage are
    # the union's, not one shard's.
    merged = json.loads((output_dir / RESULTS_FILE_NAME).read_text(encoding="utf-8"))
    assert record["report_id"] == merged["metadata"]["report_id"]
    assert scan_history.run_order_key(record["report_id"]) is not None
    assert record["coverage"]["evaluated_scanners"] == sorted(SCANNERS)
    assert len(record["findings"]) == sum(len(rows) for rows in FINDINGS.values())


def test_a_merge_with_history_disabled_records_nothing(tmp_path):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(False))
    output_dir = tmp_path / "merged"

    result = _invoke(_merge_args(shard_paths, output_dir))

    assert result.exit_code == 2, result.output
    assert (output_dir / RESULTS_FILE_NAME).is_file()
    assert list(scan_history.record_names(output_dir)) == []
    assert not scan_history.history_dir(output_dir).exists()


def test_config_overrides_enable_recording_at_the_merge(tmp_path):
    # The shards' scans did not enable history; the operator turns it on at the
    # merge with --config-overrides, the knob the merge gives the operator for
    # settings the shards recorded (apply_operator_overrides).
    shard_paths = write_shards(tmp_path / "artifacts", build_shards(3))
    # The control: the same shards merged without the override record nothing, so the
    # one record below is the override's.
    without = tmp_path / "merged-without-the-override"
    control = _invoke(_merge_args(shard_paths, without))
    assert control.exit_code == 2, control.output
    assert list(scan_history.record_names(without)) == []
    assert not scan_history.history_dir(without).exists()

    output_dir = tmp_path / "merged"
    args = _merge_args(shard_paths, output_dir) + [
        "--config-overrides",
        "global_settings.history.enabled=true",
    ]

    result = _invoke(args)

    assert result.exit_code == 2, result.output
    assert len(list(scan_history.record_names(output_dir))) == 1


def test_a_re_merge_of_the_same_shards_replaces_its_record(tmp_path, merge_warnings):
    # The merged report_id is derived from the shard ids (_union_report_id), so
    # merging the same shards again writes the same record name: the history
    # holds one run, not one entry per invocation of ``ash merge``.
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True))
    output_dir = tmp_path / "merged"

    first = _invoke(_merge_args(shard_paths, output_dir))
    assert first.exit_code == 2, first.output
    (name,) = scan_history.record_names(output_dir)
    path = scan_history.history_dir(output_dir) / name
    # A changed copy where the record is, its rows taken out: a second merge that
    # skipped or failed its write would leave it in place of the merged run's record.
    changed = json.loads(path.read_text(encoding="utf-8"))
    changed["findings"] = []
    path.write_text(json.dumps(changed), encoding="utf-8")

    second = _invoke(_merge_args(shard_paths, output_dir))
    assert second.exit_code == 2, second.output

    assert list(scan_history.record_names(output_dir)) == [name]
    record = scan_history.read_run_record(path)
    assert record is not None
    assert len(record["findings"]) == sum(len(rows) for rows in FINDINGS.values())
    assert _about(merge_warnings, "Could not record") == [], merge_warnings


@pytest.fixture
def merge_warnings(tmp_path, monkeypatch):
    """The warnings a merge logs, kept as text, for a merge run as a collector job.

    ``ASH_CONFIG`` is what ``--config`` reads when it is not given, so it is out of
    the environment and the merge's operator base is the defaults without a file.
    The working directory holds nothing the merge could read, and none of the files
    a test writes is in its tree.
    """
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    collector = tmp_path / "collector"
    collector.mkdir()
    monkeypatch.chdir(collector)
    messages: list[str] = []
    monkeypatch.setattr(
        ASH_LOGGER,
        "warning",
        lambda message, *args, **kwargs: messages.append(str(message)),
    )
    return messages


def _operator_config(tmp_path: Path, history: dict) -> str:
    """A ``--config`` file outside the working directory's tree, with this history."""
    path = tmp_path / "operator" / "ash.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"project_name": "test-merge", "global_settings": {"history": history}}
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return str(path)


def _seed_older_records(output_dir: Path) -> list[str]:
    """Three run records older than the merge's own, as a reused directory holds."""
    directory = scan_history.history_dir(output_dir)
    directory.mkdir(parents=True)
    names = [f"ASH-202001010000{index:02d}-{index:012x}.json" for index in (1, 2, 3)]
    for name in names:
        (directory / name).write_text("{}", encoding="utf-8")
    return names


def _about(messages: Sequence[str], text: str) -> list[str]:
    """The captured warnings that hold ``text``."""
    return [message for message in messages if text in message]


def test_a_recorded_keep_runs_below_the_default_does_not_prune_the_merge(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True, 1))
    output_dir = tmp_path / "merged"
    seeded = _seed_older_records(output_dir)

    result = _invoke(_merge_args(shard_paths, output_dir))

    # The scanned tree's configuration asked for one record. The merge keeps the
    # operator's own bound, the default of 50, and says so: the earlier runs'
    # records in its reused output directory stay.
    assert result.exit_code == 2, result.output
    names = list(scan_history.record_names(output_dir))
    assert set(seeded) <= set(names), names
    assert len(names) == len(seeded) + 1, names
    named = _about(merge_warnings, "global_settings.history.keep_runs")
    assert len(named) == 1, merge_warnings
    expected = "not the 1 the shards recorded in global_settings.history.keep_runs"
    assert expected in named[0]
    assert "--config-overrides global_settings.history.keep_runs=1" in named[0]


def test_an_operators_enabled_that_does_not_apply_is_named_with_its_override(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(False))
    output_dir = tmp_path / "merged"
    operator = _operator_config(tmp_path, {"enabled": True})

    result = _invoke([*_merge_args(shard_paths, output_dir), "--config", operator])

    # The shards' value applies, as it does for the verdict: nothing is recorded,
    # and the operator is told which override records.
    assert result.exit_code == 2, result.output
    assert list(scan_history.record_names(output_dir)) == []
    named = _about(merge_warnings, "global_settings.history.enabled")
    assert len(named) == 1, merge_warnings
    assert "--config-overrides global_settings.history.enabled=true" in named[0]


def test_an_operators_disabled_history_does_not_stop_the_shards_recording(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True))
    output_dir = tmp_path / "merged"
    operator = _operator_config(tmp_path, {"enabled": False})

    result = _invoke([*_merge_args(shard_paths, output_dir), "--config", operator])

    # The shards' value applies in this direction too: the merge records its run, and
    # the operator is told which override turns recording off.
    assert result.exit_code == 2, result.output
    assert len(list(scan_history.record_names(output_dir))) == 1
    named = _about(merge_warnings, "global_settings.history.enabled")
    assert len(named) == 1, merge_warnings
    assert "--config-overrides global_settings.history.enabled=false" in named[0]


def test_an_operators_keep_runs_below_the_shards_is_named_with_its_override(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True))
    output_dir = tmp_path / "merged"
    seeded = _seed_older_records(output_dir)
    operator = _operator_config(tmp_path, {"keep_runs": 5})

    result = _invoke([*_merge_args(shard_paths, output_dir), "--config", operator])

    # The shards recorded the default of 50, which is more than the 5 in --config,
    # so 50 applies and the earlier records stay.
    assert result.exit_code == 2, result.output
    names = list(scan_history.record_names(output_dir))
    assert set(seeded) <= set(names), names
    named = _about(merge_warnings, "global_settings.history.keep_runs")
    assert len(named) == 1, merge_warnings
    assert "--config-overrides global_settings.history.keep_runs=5" in named[0]


def test_an_operators_own_keep_runs_is_the_floor_for_a_lower_recorded_one(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True, 1))
    output_dir = tmp_path / "merged"
    seeded = _seed_older_records(output_dir)
    operator = _operator_config(tmp_path, {"keep_runs": 3})

    result = _invoke([*_merge_args(shard_paths, output_dir), "--config", operator])

    # The merge's own run and the two newest earlier ones: the operator's 3, not the
    # shards' 1 and not the default.
    assert result.exit_code == 2, result.output
    names = list(scan_history.record_names(output_dir))
    assert len(names) == 3, names
    assert names[:2] == seeded[1:], names
    named = _about(merge_warnings, "global_settings.history.keep_runs")
    assert len(named) == 1, merge_warnings
    assert "keeps 3 run records in its history, not the 1" in named[0]


def test_an_override_naming_keep_runs_lifts_the_floor_and_the_warning(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True, 1))
    output_dir = tmp_path / "merged"
    _seed_older_records(output_dir)
    args = [
        *_merge_args(shard_paths, output_dir),
        "--config-overrides",
        "global_settings.history.keep_runs=1",
    ]

    result = _invoke(args)

    # The operator chose the retention at the merge: only the merged run remains,
    # and nothing about the history is said.
    assert result.exit_code == 2, result.output
    merged = json.loads((output_dir / RESULTS_FILE_NAME).read_text(encoding="utf-8"))
    report_id = merged["metadata"]["report_id"]
    assert list(scan_history.record_names(output_dir)) == [f"{report_id}.json"]
    assert _about(merge_warnings, "global_settings.history") == []


def test_an_operators_config_that_agrees_with_the_shards_names_nothing(
    tmp_path, merge_warnings
):
    shard_paths = write_shards(tmp_path / "artifacts", _shards_with_history(True))
    output_dir = tmp_path / "merged"
    operator = _operator_config(tmp_path, {"enabled": True, "keep_runs": 50})

    result = _invoke([*_merge_args(shard_paths, output_dir), "--config", operator])

    assert result.exit_code == 2, result.output
    assert len(list(scan_history.record_names(output_dir))) == 1
    assert _about(merge_warnings, "global_settings.history") == []


@pytest.mark.parametrize(
    ("override", "names_it"),
    [
        ("global_settings.history.keep_runs=1", True),
        ("global_settings.history.keep-runs=1", True),
        ("global-settings.history.keep_runs=1", True),
        ("global_settings.history.keep_runs+=1", True),
        ('global_settings.history={"keep_runs": 1}', True),
        ('global_settings={"history": {"keep_runs": 1}}', True),
        ("global_settings.history.enabled=true", False),
        ("global_settings.history.keep_runs_extra=1", False),
        ("global_settings.severity_threshold=HIGH", False),
        ("scanners.semgrep.options.keep_runs=1", False),
    ],
)
def test_an_override_names_a_setting_it_writes_or_a_section_that_holds_it(
    override, names_it
):
    from automated_security_helper.cli.merge import _overrides_name

    keep_runs = ("global_settings", "history", "keep_runs")

    assert _overrides_name([override], keep_runs) is names_it


def test_an_override_of_one_history_setting_does_not_name_the_other():
    from automated_security_helper.cli.merge import _overrides_name

    enabled = ("global_settings", "history", "enabled")

    assert not _overrides_name(["global_settings.history.keep_runs=1"], enabled)
    assert _overrides_name(["global_settings.history.enabled=true"], enabled)
