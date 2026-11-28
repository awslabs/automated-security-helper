"""The unused-suppressions report names what it cannot decide and what an entry is."""

import json
from pathlib import Path

import pytest
import yaml

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.config_linter import ConfigLinter
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.plugin_modules.ash_builtin.reporters.unused_suppressions_reporter import (
    UnusedSuppressionsReporter,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    oversized_text,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

RULE = "AwsSolutions-IAM5"
STACK = "cdk.out/Stack.template.json"


def _scoped(applies_to, reason):
    return {
        "rule_id": RULE,
        "path": STACK,
        "reason": reason,
        "scope": {"engines": {"cdk-nag": {"applies_to": applies_to}}},
    }


def _document(extra=None):
    suppressions = [
        _scoped("Resource::*", "wildcard on log groups"),
        _scoped("Action::s3:*", "wildcard on one bucket"),
        {"rule_id": "B101", "path": "src/a.py", "reason": "test asserts"},
        {"rule_id": "B602", "path": "src/b.py", "reason": "constant command"},
    ]
    if extra is not None:
        suppressions.append(extra)
    return {
        "project_name": "unused-report",
        "global_settings": {"suppressions": suppressions},
    }


def _report(tmp_path, document, used_ids):
    config = AshConfig.model_validate(document)
    context = PluginContext(
        source_dir=tmp_path / "source",
        output_dir=tmp_path / "output",
        work_dir=tmp_path / "work",
        config=config,
    )
    model = AshAggregatedResults()
    model.used_suppressions = set(used_ids(config))
    reporter = UnusedSuppressionsReporter(context=context)
    return config, json.loads(reporter.report(model))


def _ids(config, *indexes):
    entries = config.global_settings.suppressions
    return [entries[i].id for i in indexes]


def _report_of_a_config_file(tmp_path, entry_lines):
    """Load a config file whose suppressions hold a literal entry, the entry
    under test and another literal entry, and report nothing as used.

    Returns the config, the report text and the report parsed."""
    from automated_security_helper.config.resolve_config import resolve_config

    head = (
        "project_name: demo\n"
        "global_settings:\n"
        "  suppressions:\n"
        "    - rule_id: B101\n"
        "      path: src/a.py\n"
        "      reason: test asserts\n"
    )
    tail = "    - rule_id: B602\n      path: src/b.py\n      reason: constant command\n"
    path = write_text(tmp_path / ".ash.yaml", head + entry_lines + tail)
    config = resolve_config(config_path=path, source_dir=tmp_path)
    context = PluginContext(
        source_dir=tmp_path,
        output_dir=tmp_path / "output",
        work_dir=tmp_path / "work",
        config=config,
    )
    model = AshAggregatedResults()
    model.used_suppressions = set()
    text = UnusedSuppressionsReporter(context=context).report(model)
    return config, text, json.loads(text)


def test_an_environment_read_resource_id_is_reported_by_its_reference(
    tmp_path, monkeypatch
):
    from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed

    # A config file reads only ASH_-prefixed names, so any other name would be
    # left as written and the case would read nothing from the environment.
    monkeypatch.setenv("ASH_DL_TARGET", CANARY + "-resource")
    config, text, data = _report_of_a_config_file(
        tmp_path,
        f"    - rule_id: {RULE}\n"
        f"      path: {STACK}\n"
        "      reason: scoped\n"
        "      resource_id: ${ASH_DL_TARGET}\n"
        "      scope:\n"
        "        engines:\n"
        "          cdk-nag:\n"
        "            applies_to: Resource::*\n",
    )
    # The value was read: the model holds it where the report must not.
    assert config.global_settings.suppressions[1].scope.resource_id == (
        CANARY + "-resource"
    )
    unused = data["unused_suppressions"]
    assert [e["rule_id"] for e in unused] == ["B101", RULE, "B602"]
    assert unused[1]["resource_id"] == "${ASH_DL_TARGET}"
    assert unused[1]["scope"]["resource_id"] == "${ASH_DL_TARGET}"
    assert "scope" not in unused[0] and "scope" not in unused[2]
    assert_not_echoed([text])


def test_an_environment_read_engine_name_is_reported_by_its_reference(
    tmp_path, monkeypatch
):
    from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed

    monkeypatch.setenv("ASH_DL_ENGINE", CANARY + "-engine")
    config, text, data = _report_of_a_config_file(
        tmp_path,
        f"    - rule_id: {RULE}\n"
        f"      path: {STACK}\n"
        "      reason: scoped\n"
        "      scope:\n"
        "        engines:\n"
        "          ${ASH_DL_ENGINE}:\n"
        "            applies_to: Resource::*\n",
    )
    # The name was read: the model holds it where the report must not.
    assert list(config.global_settings.suppressions[1].scope.engines) == [
        CANARY + "-engine"
    ]
    unused = data["unused_suppressions"]
    assert [e["rule_id"] for e in unused] == ["B101", RULE, "B602"]
    assert unused[1]["scope"]["engines"] == {"${ASH_DL_ENGINE}": {}}
    assert "scope" not in unused[0] and "scope" not in unused[2]
    assert_not_echoed([text])


def test_control_all_used(tmp_path, capture):
    document = _document()
    document["global_settings"]["suppressions"].pop(1)
    _, data = _report(tmp_path, document, lambda c: _ids(c, 0, 1, 2))
    assert data["summary"]["unused_suppressions"] == 0
    assert data["summary"]["used_suppressions"] == 3
    assert "undecided_suppressions" not in data
    assert_no_ash_warning(capture)


def test_entries_sharing_an_id_are_named_not_silently_dropped(tmp_path, capture):
    """Two entries differing only inside an engine block share one id."""
    config, data = _report(tmp_path, _document(), lambda c: _ids(c, 0, 2))
    entries = config.global_settings.suppressions
    assert entries[0].id == entries[1].id
    summary = data["summary"]
    assert summary["total_suppressions"] == 4
    assert summary["used_suppressions"] == 3
    assert summary["unused_suppressions"] == 1
    assert [e["rule_id"] for e in data["unused_suppressions"]] == ["B602"]
    undecided = data["undecided_suppressions"]
    assert [u["location"] for u in undecided] == [
        "global_settings.suppressions[0]",
        "global_settings.suppressions[1]",
    ]
    assert summary["undecided_suppressions"] == 2
    assert_ash_warning_naming(
        capture,
        "global_settings.suppressions[0]",
        "global_settings.suppressions[1]",
    )


def test_when_neither_sharing_entry_is_used_both_are_unused(tmp_path, capture):
    _, data = _report(tmp_path, _document(), lambda c: _ids(c, 2, 3))
    assert data["summary"]["unused_suppressions"] == 2
    assert "undecided_suppressions" not in data
    assert_no_ash_warning(capture)


def test_nothing_used_lists_everything_unused(tmp_path):
    _, data = _report(tmp_path, _document(), lambda c: [])
    assert data["summary"]["total_suppressions"] == 4
    assert data["summary"]["used_suppressions"] == 0
    assert data["summary"]["unused_suppressions"] == 4
    assert "undecided_suppressions" not in data


def test_an_entry_scoped_to_an_unknown_engine_is_listed_unused(tmp_path):
    extra = {
        "rule_id": "X1",
        "path": "src/z.py",
        "reason": "r",
        "scope": {"engines": {"no-such-engine": {"applies_to": "Resource::*"}}},
    }
    _, data = _report(tmp_path, _document(extra), lambda c: _ids(c, 0, 1, 2, 3))
    assert [e["rule_id"] for e in data["unused_suppressions"]] == ["X1"]


def test_an_entry_whose_path_names_no_file_is_listed_unused(tmp_path):
    extra = {"rule_id": "X1", "path": "./", "reason": "r"}
    _, data = _report(tmp_path, _document(extra), lambda c: _ids(c, 0, 1, 2, 3))
    assert [e["rule_id"] for e in data["unused_suppressions"]] == ["X1"]


def test_an_oversized_reason_is_listed_whole(tmp_path):
    big = oversized_text(1024 * 1024)
    extra = {"rule_id": "X1", "path": "src/z.py", "reason": big}
    _, data = _report(tmp_path, _document(extra), lambda c: _ids(c, 0, 1, 2, 3))
    assert data["unused_suppressions"][0]["reason"] == big


def test_a_lone_surrogate_in_a_reason_is_measured(tmp_path):
    extra = {"rule_id": "X1", "path": "src/z.py", "reason": "r" + LONE_SURROGATE}
    config = AshConfig.model_validate(_document(extra))
    context = PluginContext(
        source_dir=tmp_path / "source",
        output_dir=tmp_path / "output",
        work_dir=tmp_path / "work",
        config=config,
    )
    model = AshAggregatedResults()
    model.used_suppressions = set()
    text = UnusedSuppressionsReporter(context=context).report(model)
    assert json.loads(text)["unused_suppressions"][-1]["reason"] == "r" + LONE_SURROGATE


def _lint_inputs(tmp_path: Path):
    """A config holding an unscoped entry and its unused scoped twin."""
    config_path = write_text(
        tmp_path / ".ash.yaml",
        "project_name: demo\n"
        "global_settings:\n"
        "  suppressions:\n"
        f"    - rule_id: {RULE}\n"
        f"      path: {STACK}\n"
        "      reason: wildcard everywhere\n"
        f"    - rule_id: {RULE}\n"
        f"      path: {STACK}\n"
        "      reason: wildcard on one resource\n"
        "      resource_id: Stack/NoSuchThing/Resource\n"
        "    - rule_id: B101\n"
        "      path: src/a.py\n"
        "      reason: test asserts\n",
    )
    return config_path


def test_the_report_carries_the_scope_of_an_unused_scoped_entry(tmp_path):
    from automated_security_helper.config.resolve_config import resolve_config

    config_path = _lint_inputs(tmp_path)
    # The report's config is the file's own, loaded as a scan loads it, so its
    # entries are the ones the fix edits and not a copy written beside the file.
    config = resolve_config(config_path=config_path, source_dir=tmp_path)
    context = PluginContext(
        source_dir=tmp_path,
        output_dir=tmp_path / "output",
        work_dir=tmp_path / "work",
        config=config,
    )
    model = AshAggregatedResults()
    entries = config.global_settings.suppressions
    model.used_suppressions = {entries[0].id, entries[2].id}
    report = json.loads(UnusedSuppressionsReporter(context=context).report(model))
    assert len(report["unused_suppressions"]) == 1
    unused = report["unused_suppressions"][0]
    assert unused["resource_id"] == "Stack/NoSuchThing/Resource"
    assert unused["scope"]["resource_id"] == "Stack/NoSuchThing/Resource"
    on_file = yaml.safe_load(config_path.read_text(encoding="utf-8"))

    report_path = write_text(tmp_path / "unused-suppressions.json", json.dumps(report))
    fixed, issues, _ = ConfigLinter.fix_unused_suppressions(
        config_path, report_path=report_path
    )
    assert len(issues) == 1
    assert issues[0].path == "global_settings.suppressions[1]"
    lines = fixed.splitlines()
    # The used unscoped twin and the used entry keep their lines.
    assert "      reason: wildcard everywhere" in lines
    assert "      reason: test asserts" in lines
    assert not any(line.strip() == "reason: wildcard on one resource" for line in lines)
    # The text read back as the config loader reads it: the unscoped twin keeps
    # its own fields, with no resource_id, and the one entry gone is the unused one.
    kept = yaml.safe_load(fixed)["global_settings"]["suppressions"]
    assert kept == [
        {"rule_id": RULE, "path": STACK, "reason": "wildcard everywhere"},
        {"rule_id": "B101", "path": "src/a.py", "reason": "test asserts"},
    ]
    # The control: taking the used twin out instead would leave these two, and
    # the check above tells that outcome from the right one.
    written = on_file["global_settings"]["suppressions"]
    assert [written[1], written[2]] != kept


def test_an_engine_scoped_unused_entry_reports_engine_names_only(tmp_path):
    extra = {
        "rule_id": "X9",
        "path": "src/z.py",
        "reason": "r",
        "scope": {"engines": {"cdk-nag": {"applies_to": "Resource::*"}}},
    }
    _, data = _report(tmp_path, _document(extra), lambda c: _ids(c, 0, 1, 2, 3))
    unused = data["unused_suppressions"]
    assert [e["rule_id"] for e in unused] == ["X9"]
    assert unused[0]["scope"]["engines"] == {"cdk-nag": {}}
