# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What ASH writes of a configuration holds each value its files read from the
environment as the file wrote it, never the value.

A scan records its configuration in its results file, and ``ash merge`` and
``ash report`` read that record instead of the configuration's files. The
scan's config here reads a canary from the environment as a plain ``${VAR}``,
as ``!ENV ${VAR}``, as ``${VAR:default}`` with the variable set, and as a key
under ``scanners``. The canary is in the environment of every command, as it
would be for a collector holding the same secrets, and is asserted to appear in
no results file, no recorded configuration, and nothing a command prints or logs
(``ash scan --debug``, ``ash merge --debug``, ``ash report --debug``). The
record holds each reference as written instead.

The same config reads ``severity_threshold``, a fixed-choice field that cannot
hold a reference, from the environment: ``ash merge`` and ``ash report`` refuse
it (exit 3, naming the field and the reference) unless the operator supplies it.

Also covered: a reference whose variable is unset records the default the file
wrote, or null; an environment value equal to another field's value leaves that
field alone; a relative path the load anchored has only its environment part
replaced, and one it folded a ``..`` or ``./`` out of is recorded as its
directory and the reference, the directory being ``<value>`` where the file's
own path came from a variable; a list the load made of one reference's text is
recorded as that reference, and so is a value its field's own validation respells
(a reporter's ``output_format``, lowercased), whatever spelling the variable
holds; a ``patch`` value, a base's value and a TOML value
are recorded as written; and the other writers of a resolved config (MCP
``get_config``, ``ash config get``, and the profile file the MCP server writes
for a session) hold the reference, while the config they load back still reads
the value, except that a session copy refuses a profile whose relative path the
load folded, or that a base a variable chose writes itself; and ``ash config
update`` refuses a file with references rather than rewrite each with its value.

The positive controls: the scan's in-run report, rendered from the live
config, holds the canary, so the scan did read the values; and each recorded
reference is asserted where the value would otherwise be.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Dict, List, Tuple

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

CANARY = "ash-canary-5b1d-9876543210"
SHARD_CONFIG = (
    "project_name: ${ASH_PROBE_CANARY}\n"
    "global_settings:\n"
    "  severity_threshold: ${ASH_PROBE_SEV}\n"
    "reporters:\n"
    "  gitlab-cyclonedx:\n"
    "    options:\n"
    "      language_override: !ENV ${ASH_PROBE_CANARY}\n"
    "      package_manager_override: ${ASH_PROBE_CANARY:fallback}\n"
    "scanners:\n"
    "  ${ASH_PROBE_CANARY}:\n"
    "    enabled: false\n"
)
DEFAULTS_CONFIG = (
    "project_name: probe-defaults\n"
    "global_settings:\n"
    "  severity_threshold: ${ASH_PROBE_UNSET:LOW}\n"
    "reporters:\n"
    "  gitlab-cyclonedx:\n"
    "    options:\n"
    "      package_manager_override: ${ASH_PROBE_UNSET:None}\n"
)
#: An override's value is the operator's, not the environment's, but it can be
#: a credential, so no debug line prints it either.
OVERRIDE_VALUE = "override-canary-31d7"
SEVERITY_OVERRIDE = [
    "--config-overrides",
    "global_settings.severity_threshold=MEDIUM",
    "--config-overrides",
    f"reporters.gitlab-cyclonedx.options.category={OVERRIDE_VALUE}",
]
SHOWN_SECTION = "Found config for reporter plugin gitlab-cyclonedx"
ENV = {
    "ASH_PROBE_CANARY": CANARY,
    "ASH_PROBE_SEV": "MEDIUM",
}


def _log_files(directory: Path) -> List[Path]:
    return sorted(
        path
        for path in directory.rglob("*")
        if path.is_file() and path.name.endswith((".log", ".log.jsonl"))
    )


def _scan_args(debug: bool) -> List[str]:
    return [
        "scan",
        "--no-progress",
        "--source-dir",
        "src",
        "--output-dir",
        "shard",
        "--scanners",
        "detect-secrets",
        "--no-fail-on-incomplete-scanners",
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        *(["--debug"] if debug else []),
    ]


def _tree(root: Path, config: str) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (root / "src" / ".ash.yaml").write_text(config, encoding="utf-8")
    return root


def _logging_is_on() -> List[str]:
    """Turn ASH's logging back on if something earlier on this worker turned it off.

    ``logging.config.dictConfig`` with its default ``disable_existing_loggers``
    sets ``disabled`` on every logger that exists, and libraries call it when they
    are imported (tests/conftest.py, ``_restore_ash_logger_switches``). That
    fixture restores the switches after each test, but this module's ``runs`` is
    module scoped, so it runs outside that protection, and a disabled ``ash``
    logger drops every record before a handler sees it: the scan and the merge
    still succeed, nothing is printed or logged, and the checks that the canary is
    in no output pass without reading anything. A run here is only evidence if it
    could have logged. Returns what it had to turn back on, for the failure
    message of the check that the debug lines were written.
    """
    turned_on = []
    if logging.root.manager.disable:
        turned_on.append(f"logging.disable({logging.root.manager.disable})")
    logging.disable(logging.NOTSET)
    for name, logger in list(logging.root.manager.loggerDict.items()):
        if isinstance(logger, logging.Logger) and (
            name == "ash" or name.startswith(("ash.", "automated_security_helper"))
        ):
            if logger.disabled:
                turned_on.append(name)
            logger.disabled = False
    return turned_on


class _EnabledRunner(CliRunner):
    """A CliRunner that makes sure ASH's logging is on before each command."""

    turned_on: List[str]

    def invoke(self, *args, **kwargs):
        self.turned_on = [*getattr(self, "turned_on", []), *_logging_is_on()]
        return super().invoke(*args, **kwargs)


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory):
    """One shard scan of each config, then ash merge and ash report over the first.

    The logger writes the JSONL log as well as ash.log in every run.
    """
    from automated_security_helper.utils import log

    root = _tree(tmp_path_factory.mktemp("env-record"), SHARD_CONFIG)
    defaults_root = _tree(tmp_path_factory.mktemp("env-defaults"), DEFAULTS_CONFIG)
    operator = root / "operator.yaml"
    operator.write_text("global_settings:\n  severity_threshold: MEDIUM\n", "utf-8")
    get_logger = log.get_logger

    def both(*args, **kwargs):
        kwargs["log_format"] = "BOTH"
        return get_logger(*args, **kwargs)

    runner = _EnabledRunner()
    found: Dict[str, object] = {"root": root, "defaults_root": defaults_root}
    with pytest.MonkeyPatch.context() as mp:
        for name, value in ENV.items():
            mp.setenv(name, value)
        mp.delenv("ASH_PROBE_UNSET", raising=False)
        mp.delenv("ASH_CONFIG", raising=False)
        mp.setattr(log, "get_logger", both)
        env = {"COLUMNS": "300"}
        mp.chdir(defaults_root)
        found["defaults_scan"] = runner.invoke(app, _scan_args(False), env=env)
        found["defaults_merge"] = runner.invoke(
            app,
            [
                "merge",
                "--results",
                str(defaults_root / "shard" / "ash_aggregated_results.json"),
                "--output-dir",
                "merged",
            ],
            env=env,
        )
        mp.chdir(root)
        found["scan"] = runner.invoke(app, _scan_args(True), env=env)
        shard_results = str(root / "shard" / "ash_aggregated_results.json")

        def merge(output: str, *extra: str):
            return runner.invoke(
                app,
                ["merge", "--results", shard_results, "--output-dir", output]
                + ["--debug", *extra],
                env=env,
            )

        def report(*extra: str):
            return runner.invoke(
                app,
                ["report", "--format", "gitlab-cyclonedx"]
                + ["--output-dir", str(root / "shard"), "--debug", *extra],
                env=env,
            )

        found["merge_refused"] = merge("merged-refused")
        found["merge"] = merge("merged", *SEVERITY_OVERRIDE)
        found["merge_config"] = merge("merged-config", "--config", str(operator))
        found["report_refused"] = report()
        found["report"] = report(*SEVERITY_OVERRIDE)
    found["logging turned back on"] = runner.turned_on
    return found


def _results(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _gitlab_options(config: dict) -> dict:
    reporters = config["reporters"]
    section = reporters.get("gitlab-cyclonedx") or reporters["gitlab_cyclonedx"]
    return section["options"]


def _channels(runs, command: str, directory: Path) -> Dict[str, str]:
    result = runs[command]
    return {
        f"{command} stdout": result.stdout,
        f"{command} stderr": result.stderr,
        **{
            f"{command} {path.relative_to(runs['root']).as_posix()}": path.read_text(
                encoding="utf-8", errors="replace"
            )
            for path in _log_files(directory)
        },
    }


def test_the_scan_ran_with_the_values(runs):
    """The control for every test here: the scan wrote its results, and its
    in-run report, rendered from the live config, holds the value it read."""
    assert runs["scan"].exit_code == 0, runs["scan"].output
    shard = runs["root"] / "shard"
    assert (shard / "ash_aggregated_results.json").is_file()
    assert CANARY in (shard / "reports" / "ash.html").read_text(encoding="utf-8")


def test_the_shard_records_each_reference_as_written(runs):
    data = _results(runs["root"] / "shard" / "ash_aggregated_results.json")
    config = data["ash_config"]
    assert config["project_name"] == "${ASH_PROBE_CANARY}"
    assert config["global_settings"]["severity_threshold"] == "${ASH_PROBE_SEV}"
    options = _gitlab_options(config)
    assert options["language_override"] == "!ENV ${ASH_PROBE_CANARY}"
    assert options["package_manager_override"] == "${ASH_PROBE_CANARY:fallback}"
    assert "${ASH_PROBE_CANARY}" in config["scanners"]
    # The section is disabled and still listed: the roster is what the
    # configuration declares, and the record holds the key as the file wrote it,
    # not as the environment resolved it.
    expected = data["metadata"]["expected_scanners"]
    assert "${ASH_PROBE_CANARY}" in expected
    assert CANARY not in expected


def test_the_results_files_hold_no_env_value(runs):
    root = runs["root"]
    files = [
        root / "shard" / "ash_aggregated_results.json",
        root / "merged" / "ash_aggregated_results.json",
        root / "merged-config" / "ash_aggregated_results.json",
    ]
    # The control: each merge that was given the field wrote its results.
    assert all(path.is_file() for path in files), files
    leaked = [
        path.relative_to(root).as_posix()
        for path in files
        if CANARY in path.read_text(encoding="utf-8")
    ]
    assert leaked == [], leaked


def test_the_merged_record_holds_the_references_and_the_supplied_field(runs):
    assert runs["merge"].exit_code == 0, runs["merge"].output
    config = _results(runs["root"] / "merged" / "ash_aggregated_results.json")[
        "ash_config"
    ]
    assert config["project_name"] == "${ASH_PROBE_CANARY}"
    assert config["global_settings"]["severity_threshold"] == "MEDIUM"
    assert _gitlab_options(config)["language_override"] == "!ENV ${ASH_PROBE_CANARY}"


def test_a_free_string_reference_loads_back_as_written(runs):
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    path = runs["root"] / "shard" / "ash_aggregated_results.json"
    model = AshAggregatedResults.model_validate_json(path.read_text(encoding="utf-8"))
    assert model.ash_config is not None
    assert model.ash_config.project_name == "${ASH_PROBE_CANARY}"
    assert [field for field, _ in model.ash_config._unreadable_references] == [
        "global_settings.severity_threshold"
    ]


@pytest.mark.parametrize("command", ["merge_refused", "report_refused"])
def test_a_field_that_cannot_hold_the_reference_is_refused(runs, command):
    result = runs[command]
    assert result.exit_code == 3, result.output
    output = " ".join(result.output.split())
    assert "global_settings.severity_threshold" in output, output
    assert "${ASH_PROBE_SEV}" in output, output
    assert "global_settings.severity_threshold=<value>" in output, output


@pytest.mark.parametrize("command", ["merge", "merge_config", "report"])
def test_the_operator_supplies_the_field(runs, command):
    result = runs[command]
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    "command, directory",
    [
        ("scan", "shard"),
        ("merge", "merged"),
        ("merge_refused", "merged-refused"),
        ("merge_config", "merged-config"),
        ("report", "shard/reports"),
        ("report_refused", "shard/reports"),
    ],
)
def test_no_output_holds_an_env_value(runs, command, directory):
    channels = _channels(runs, command, runs["root"] / directory)
    leaked = [name for name, text in channels.items() if CANARY in text]
    assert leaked == [], leaked


def _report_document(stdout: str) -> Tuple[dict, str]:
    """The JSON document ``ash report`` writes to stdout when no output file is
    asked for, and the rest of stdout around it.

    The document may be printed on one line or pretty-printed over many: it runs
    from the first line that opens an object to the last line that closes one,
    and a log line printed before it starts with its level, not with a brace."""
    lines = stdout.splitlines(keepends=True)
    opens = [index for index, line in enumerate(lines) if line.lstrip().startswith("{")]
    closes = [index for index, line in enumerate(lines) if line.rstrip().endswith("}")]
    assert opens and closes, stdout
    first, last = opens[0], closes[-1]
    document = json.loads("".join(lines[first : last + 1]))
    return document, "".join(lines[:first] + lines[last + 1 :])


@pytest.mark.parametrize(
    "command, directory", [("merge", "merged"), ("report", "shard/reports")]
)
def test_no_output_holds_an_override_value(runs, command, directory):
    channels = _channels(runs, command, runs["root"] / directory)
    if command == "report":
        # The report command prints the gitlab-cyclonedx document itself on
        # stdout, and the document carries the reporter's category option as
        # the GitLab property it is required to write, an empty inventory
        # included. The override's value may stand there, once, and nowhere
        # else on stdout.
        document, rest = _report_document(channels.pop("report stdout"))
        channels["report stdout outside the document"] = rest
        holders = [
            entry
            for entry in document["metadata"]["properties"]
            if OVERRIDE_VALUE in str(entry.get("value", ""))
        ]
        assert holders == [
            {"name": "gitlab:dependency_scanning:category", "value": OVERRIDE_VALUE}
        ], holders
        assert json.dumps(document).count(OVERRIDE_VALUE) == 1
    leaked = [name for name, text in channels.items() if OVERRIDE_VALUE in text]
    assert leaked == [], leaked
    # The control: the merge applied the override, so its value was there to
    # print.
    if command == "merge":
        merged = _results(runs["root"] / "merged" / "ash_aggregated_results.json")
        assert _gitlab_options(merged["ash_config"])["category"] == OVERRIDE_VALUE


@pytest.mark.parametrize(
    "command, directory",
    [("scan", "shard"), ("merge", "merged"), ("report", "shard/reports")],
)
def test_the_debug_line_showing_a_section_is_written(runs, command, directory):
    """The control for the test above: the line that shows a reporter's section,
    built from the config, is among what was checked."""
    channels = _channels(runs, command, runs["root"] / directory)
    assert any(SHOWN_SECTION in text for text in channels.values()), {
        "characters per channel": {n: len(t) for n, t in channels.items()},
        "logging turned back on before a run": runs["logging turned back on"],
    }


def test_the_scan_logs_were_written(runs):
    """The control for the scan's channels: both of its log files exist."""
    names = {path.name for path in _log_files(runs["root"] / "shard")}
    assert {"ash.log", "ash.log.jsonl"} <= names, names


def test_an_unset_reference_records_its_default_and_merge_reads_it(runs):
    assert runs["defaults_scan"].exit_code == 0, runs["defaults_scan"].output
    root = runs["defaults_root"]
    shard = _results(root / "shard" / "ash_aggregated_results.json")["ash_config"]
    assert shard["global_settings"]["severity_threshold"] == "LOW"
    assert _gitlab_options(shard)["package_manager_override"] is None
    assert runs["defaults_merge"].exit_code == 0, runs["defaults_merge"].output
    merged = _results(root / "merged" / "ash_aggregated_results.json")["ash_config"]
    assert merged["global_settings"]["severity_threshold"] == "LOW"


# ---------------------------------------------------------------------------
# Where in the record: the reference's own position
# ---------------------------------------------------------------------------


def _recorded(config) -> dict:
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    return json.loads(
        AshAggregatedResults(ash_config=config).model_dump_json(by_alias=True)
    )["ash_config"]


@pytest.fixture
def probe_env(monkeypatch):
    monkeypatch.setenv("ASH_PROBE_CANARY", CANARY)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return monkeypatch


def _operator_config(tmp_path: Path, text: str, name: str = "operator.yaml") -> Path:
    (tmp_path / "op").mkdir(exist_ok=True)
    (tmp_path / "tree").mkdir(exist_ok=True)
    path = tmp_path / "op" / name
    path.write_text(text, encoding="utf-8")
    return path


def test_an_equal_value_in_an_unrelated_field_is_left_alone(tmp_path, probe_env):
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_SAME", "production")
    path = _operator_config(
        tmp_path,
        "project_name: ${ASH_PROBE_SAME}\n"
        "reporters:\n"
        "  gitlab-cyclonedx:\n"
        "    options:\n"
        "      category: production\n",
    )
    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")
    assert config.project_name == "production"
    recorded = _recorded(config)
    assert recorded["project_name"] == "${ASH_PROBE_SAME}"
    assert _gitlab_options(recorded)["category"] == "production"


def test_an_anchored_path_has_only_its_env_part_replaced(tmp_path, probe_env):
    from automated_security_helper.config.resolve_config import resolve_config

    # Written with this platform's separator: the path is a Path once configured,
    # and on Windows a "/" in the environment's text comes back as "\", so the
    # text the environment gave is only found again when it is spelled that way.
    probe_env.setenv("ASH_PROBE_RELATIVE", os.path.join("cfg", "bandit.yaml"))
    path = _operator_config(
        tmp_path,
        "scanners:\n  bandit:\n    options:\n      config_file: ${ASH_PROBE_RELATIVE}\n",
    )
    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")
    directory = path.parent.resolve()
    # The control: the load took the relative path from the file's directory.
    assert (
        Path(str(config.scanners.bandit.options.config_file))
        == directory / "cfg" / "bandit.yaml"
    )
    # The path is a Path once configured, so its prefix is written with this
    # platform's separators (backslashes on Windows) and only the part the
    # environment gave is put back.
    recorded = _recorded(config)["scanners"]["bandit"]["options"]["config_file"]
    assert recorded == f"{directory}{os.sep}${{ASH_PROBE_RELATIVE}}"


def test_a_patch_value_and_a_base_value_are_recorded_as_written(tmp_path, probe_env):
    from automated_security_helper.config.resolve_config import resolve_config

    _operator_config(tmp_path, "project_name: ${ASH_PROBE_CANARY}\n", "base.yaml")
    path = _operator_config(
        tmp_path,
        "extends: base.yaml\n"
        "patch:\n"
        "  - op: add\n"
        "    path: /reporters\n"
        "    value:\n"
        "      gitlab-cyclonedx:\n"
        "        options:\n"
        "          language_override: ${ASH_PROBE_CANARY}\n",
    )
    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")
    assert config.project_name == CANARY
    assert config.reporters.gitlab_cyclonedx.options.language_override == CANARY
    recorded = _recorded(config)
    assert CANARY not in json.dumps(recorded)
    assert recorded["project_name"] == "${ASH_PROBE_CANARY}"
    assert _gitlab_options(recorded)["language_override"] == "${ASH_PROBE_CANARY}"


@pytest.mark.parametrize(
    "base_key, child_key",
    [("cloudwatch-logs", "cloudwatch_logs"), ("cloudwatch_logs", "cloudwatch-logs")],
)
def test_a_base_value_under_another_spelling_of_its_section_is_recorded(
    tmp_path, probe_env, base_key, child_key
):
    """A base reads a reporter's option from the environment under one spelling
    of the reporter's key, and the file extending it sets another option under
    the other spelling. The value is in neither the record nor the body an
    off-host reporter sends (to_simple_dict), and the record holds the
    reference where the merged config holds the option."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    _operator_config(
        tmp_path,
        f"reporters:\n  {base_key}:\n    options:\n"
        "      log_group_name: ${ASH_PROBE_CANARY}\n",
        "base.yaml",
    )
    path = _operator_config(
        tmp_path,
        "extends: base.yaml\n"
        f"reporters:\n  {child_key}:\n    options:\n      aws_region: us-east-1\n",
    )
    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")
    live = json.dumps(config.model_dump(by_alias=True))
    # The control: the merged config holds the value the base read.
    assert CANARY in live
    recorded = _recorded(config)
    assert CANARY not in json.dumps(recorded), recorded
    sections = [
        section
        for key, section in recorded["reporters"].items()
        if key.replace("-", "_") == "cloudwatch_logs"
    ]
    assert [s["options"]["log_group_name"] for s in sections] == [
        "${ASH_PROBE_CANARY}"
    ], sections
    body = AshAggregatedResults(ash_config=config).to_simple_dict()
    assert CANARY not in json.dumps(body, default=str)


def test_a_toml_value_is_recorded_as_written(tmp_path, probe_env):
    from automated_security_helper.config.resolve_config import resolve_config

    path = _operator_config(
        tmp_path, 'project_name = "${ASH_PROBE_CANARY}"\n', ".ashrc.toml"
    )
    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")
    assert config.project_name == CANARY
    assert _recorded(config)["project_name"] == "${ASH_PROBE_CANARY}"


# ---------------------------------------------------------------------------
# The other writers of a resolved config
# ---------------------------------------------------------------------------


def _as_written(text: str) -> dict:
    """``text``, a YAML config, with each reference as written, tag included."""
    import io

    from automated_security_helper.config.ash_config import load_yaml_config

    return load_yaml_config(io.StringIO(text), env="written")


READING_CONFIG = (
    "project_name: !ENV ${ASH_PROBE_CANARY}\n"
    "reporters:\n"
    "  gitlab-cyclonedx:\n"
    "    options:\n"
    "      language_override: ${ASH_PROBE_CANARY}\n"
)


def test_mcp_get_config_marks_each_value_read(tmp_path, probe_env):
    """A view, not a record: each value read is `<from ${VAR}>`, told apart from
    a reference left as written."""
    from automated_security_helper.cli.mcp_tools import mcp_get_config

    path = _operator_config(tmp_path, READING_CONFIG)
    resolved = mcp_get_config(config_path=str(path))
    assert CANARY not in json.dumps(resolved), resolved
    assert resolved["project_name"] == "<from ${ASH_PROBE_CANARY}>"
    assert (
        _gitlab_options(resolved)["language_override"] == "<from ${ASH_PROBE_CANARY}>"
    )


def test_mcp_get_config_raw_shows_a_toml_reference(tmp_path, probe_env):
    from automated_security_helper.cli.mcp_tools import mcp_get_config

    path = _operator_config(
        tmp_path, 'project_name = "${ASH_PROBE_CANARY}"\n', ".ashrc.toml"
    )
    raw = mcp_get_config(config_path=str(path), raw=True)
    assert raw == {"project_name": "!ENV ${ASH_PROBE_CANARY}"}, raw


def test_ash_config_get_shows_the_reference(tmp_path, probe_env):
    path = _operator_config(tmp_path, READING_CONFIG)
    result = CliRunner().invoke(
        app, ["config", "get", str(path)], env={"COLUMNS": "300"}
    )
    assert result.exit_code == 0, result.output
    assert CANARY not in result.output
    assert "${ASH_PROBE_CANARY}" in result.output


def test_ash_config_update_refuses_a_file_with_references(tmp_path, probe_env):
    """``ash config update`` writes the whole resolved config back, which would
    replace each reference with its value, so a file with environment references
    is refused with exit 1 and left as written (cli/config.py, _rewrite_refusal);
    the refusal names no value, and the file still reads the values."""
    from automated_security_helper.config.ash_config import AshConfig

    path = _operator_config(tmp_path, READING_CONFIG)
    before = path.read_bytes()
    result = CliRunner().invoke(
        app,
        ["config", "update", str(path), "--set", "fail_on_findings=false"],
        env={"COLUMNS": "300"},
    )
    assert result.exit_code == 1, result.output
    assert CANARY not in result.output
    output = " ".join(result.output.split())
    assert "Cannot update" in output, output
    assert "environment references" in output, output
    assert "edit it by hand" in output, output
    assert path.read_bytes() == before
    as_written = _as_written(path.read_text(encoding="utf-8"))
    # The file is left exactly as written: the tagged reference keeps its tag and
    # the plain one stays plain.
    assert as_written["project_name"] == "!ENV ${ASH_PROBE_CANARY}"
    assert _gitlab_options(as_written)["language_override"] == "${ASH_PROBE_CANARY}"
    reloaded = AshConfig.from_file(path)
    assert reloaded.project_name == CANARY
    assert reloaded.reporters.gitlab_cyclonedx.options.language_override == CANARY
    # The --set was not applied: the field keeps its default.
    assert reloaded.fail_on_findings == AshConfig().fail_on_findings


def test_a_profile_session_copy_reads_the_value_at_load(tmp_path, probe_env):
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.resolve_config import (
        _load_single_config_file,
        resolve_config,
    )

    probe_env.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    probe_env.setenv("ASH_MCP_TRANSPORT", "stdio")
    profile = _operator_config(tmp_path, READING_CONFIG, "profile.ash.yaml")
    registry = profile_registry.register_profiles([f"probe={profile}"])
    written = Path(
        profile_registry.materialize_session_config(
            "session-env", registry["probe"].config
        )
    )
    text = written.read_text(encoding="utf-8")
    assert CANARY not in text
    assert _as_written(text)["project_name"] == "!ENV ${ASH_PROBE_CANARY}"
    # The scan still uses the value: the copy reads it when it is loaded.
    loaded = _load_single_config_file(written)
    assert loaded.project_name == CANARY
    assert loaded.reporters.gitlab_cyclonedx.options.language_override == CANARY
    # And a scan's record of it holds the reference.
    recorded = _recorded(resolve_config(config_path=written, source_dir=tmp_path))
    assert CANARY not in json.dumps(recorded)
    assert recorded["project_name"] == "!ENV ${ASH_PROBE_CANARY}"


PATCHABLE_PROFILE = (
    "project_name: patch-me\n"
    "global_settings:\n"
    "  mcp:\n"
    "    runtime_overrides:\n"
    "      enabled: true\n"
    "      allowed_paths:\n"
    "        - /project_name\n"
    "      denied_paths: []\n"
    "reporters:\n"
    "  gitlab-cyclonedx:\n"
    "    options:\n"
    "      language_override: !ENV ${ASH_PROBE_CANARY}\n"
)


def test_a_patched_profile_copy_holds_no_value_and_the_scan_reads_it(
    tmp_path, probe_env
):
    """The copy a client patched goes in client-config/, where !ENV is not
    resolved. It holds the reference as text, the scan fills it from the
    operator's copy, and no file under client-config/ holds the value."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.cli.mcp.sandbox import session_sandbox
    from automated_security_helper.cli.mcp_tools import mcp_select_profile
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    probe_env.setenv("ASH_MCP_TRANSPORT", "stdio")
    probe_env.setenv("ASH_MCP_ALLOWED_ROOTS", str(tmp_path))
    probe_env.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    profile_registry.clear_profile_registry()
    profile_registry.clear_all_session_state()
    try:
        profile = _operator_config(tmp_path, PATCHABLE_PROFILE, "patch.ash.yaml")
        profile_registry.set_profile_registry(
            profile_registry.register_profiles([f"patchable={profile}"])
        )
        result = mcp_select_profile(
            "patchable",
            patch_ops=[{"op": "replace", "path": "/project_name", "value": "patched"}],
            session_id="session-env",
        )
        assert result["success"] is True, result
        client_copy = Path(profile_registry.resolve_session_config_path("session-env"))
        trusted = Path(
            profile_registry.resolve_session_trusted_config_path("session-env")
        )
        # The control: the client's copy is the one in client-config/.
        assert client_copy.parent == session_sandbox("session-env").client_config_dir
        files = [
            path
            for path in (tmp_path / "mcp-workspaces").rglob("*")
            if path.is_file() and "client-config" in path.parts
        ]
        assert client_copy in files, files
        leaked = [
            path.name for path in files if CANARY in path.read_text(encoding="utf-8")
        ]
        assert leaked == [], leaked

        config = resolve_config(
            config_path=client_copy,
            source_dir=tmp_path / "tree",
            trusted_config_path=trusted,
            untrusted_config=True,
        )
        # The scan uses the value, and the client's own change.
        assert config.project_name == "patched"
        assert config.reporters.gitlab_cyclonedx.options.language_override == CANARY
        recorded = _recorded(config)
        assert CANARY not in json.dumps(recorded)
        assert _gitlab_options(recorded)["language_override"] == (
            "!ENV ${ASH_PROBE_CANARY}"
        )
    finally:
        profile_registry.clear_profile_registry()
        profile_registry.clear_all_session_state()


def test_a_reference_the_client_writes_elsewhere_reads_nothing(tmp_path, probe_env):
    """Only the operator copy's own positions are filled: the same reference at
    another position stays text."""
    from automated_security_helper.config.environment_record import (
        environment_references,
        fill_environment_references,
    )

    written = {"a": "${ASH_PROBE_CANARY}"}
    references = environment_references(written, {"a": CANARY})
    filled = fill_environment_references(
        {"a": "${ASH_PROBE_CANARY}", "b": "${ASH_PROBE_CANARY}"}, references
    )
    assert filled == {"a": CANARY, "b": "${ASH_PROBE_CANARY}"}


def test_a_fill_reports_the_position_it_read_each_reference_at(tmp_path, probe_env):
    """The fill matches a list entry at any index, so a client that adds an
    entry ahead of one moves it. The positions the fill reports are the ones it
    read, so a record built from them names the entry that holds the value."""
    from automated_security_helper.config.environment_record import (
        environment_references,
        fill_environment_references,
    )

    references = environment_references(
        {"a": ["${ASH_PROBE_CANARY}"], "b": "!ENV ${ASH_PROBE_CANARY}"},
        {"a": [CANARY], "b": CANARY},
    )
    placed = []
    filled = fill_environment_references(
        {"a": ["the client's entry", "${ASH_PROBE_CANARY}"], "b": "changed"},
        references,
        placed=placed,
    )
    assert filled == {"a": ["the client's entry", CANARY], "b": "changed"}
    # Only the entry the fill read, at the index it is at now. The client's own
    # text at "b" was not a reference and is not reported.
    assert [reference.path for reference in placed] == [("a", 1)]
    assert placed[0].written == "${ASH_PROBE_CANARY}"
    assert placed[0].resolved == CANARY


def test_a_filled_reference_is_recorded_like_a_read_one(tmp_path, probe_env):
    """The record names each value by the rewrite its file's read gives. The
    references the fill read give the same rewrites and values, so a copy that
    holds the references as text is recorded as its operator's copy is."""
    from automated_security_helper.config.config_sources import (
        read_config_file_and_references,
    )
    from automated_security_helper.config.config_validator import (
        environment_record_of_references,
        environment_record_read,
    )

    path = _operator_config(tmp_path, READING_CONFIG)
    _, references = read_config_file_and_references(path)
    values, rewrites = environment_record_of_references(references)
    read_values, read_rewrites = environment_record_read([path], {})
    assert [(item.kind, item.written) for item in rewrites] == [
        ("value", "!ENV ${ASH_PROBE_CANARY}"),
        ("value", "${ASH_PROBE_CANARY}"),
    ]
    assert rewrites == read_rewrites
    assert values == read_values
    assert CANARY in values


def test_a_patch_error_names_no_value(tmp_path, probe_env):
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.core.exceptions import ASHConfigSourceError

    _operator_config(tmp_path, "project_name: ${ASH_PROBE_CANARY}\n", "base.yaml")
    path = _operator_config(
        tmp_path,
        "extends: base.yaml\n"
        "patch:\n"
        "  - op: add\n"
        "    path: /reporters/missing/options/x\n"
        "    value: ${ASH_PROBE_CANARY}\n",
    )
    with pytest.raises(ASHConfigSourceError) as raised:
        resolve_config(config_path=path, source_dir=tmp_path / "tree")
    message = str(raised.value)
    assert CANARY not in message, message
    assert "add at '/reporters/missing/options/x'" in message, message
    assert raised.value.__cause__ is None


def test_a_scans_own_reports_show_the_value_and_its_record_the_reference(runs):
    """The in-run model is the live config, so a report the scan renders shows
    the project name it read, while the results file's ash_config and the body
    an off-host reporter sends hold the reference."""
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    shard = runs["root"] / "shard"
    assert CANARY in (shard / "reports" / "ash.html").read_text(encoding="utf-8")
    stored = _results(shard / "ash_aggregated_results.json")["ash_config"]
    assert stored["project_name"] == "${ASH_PROBE_CANARY}"
    body = AshAggregatedResults.model_validate_json(
        (shard / "ash_aggregated_results.json").read_text(encoding="utf-8")
    ).to_simple_dict()
    assert body["ash_config"]["project_name"] == "${ASH_PROBE_CANARY}"
    assert CANARY not in json.dumps(body, default=str)


def test_a_bedrock_model_read_from_the_environment_is_logged_as_its_reference(
    tmp_path, probe_env
):
    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
        BedrockSummaryReporter,
    )

    path = _operator_config(
        tmp_path,
        "reporters:\n"
        "  bedrock-summary-reporter:\n"
        "    options:\n"
        "      model_id: ${ASH_PROBE_CANARY}\n",
    )
    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")
    context = PluginContext(
        source_dir=tmp_path / "tree",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "work",
        config=config,
    )
    reporter = BedrockSummaryReporter(
        context=context,
        config=config.get_plugin_config("reporter", "bedrock-summary-reporter"),
    )
    # The control: the reporter uses the value it read.
    assert reporter.config.options.model_id == CANARY
    assert reporter._model_label(CANARY) == "${ASH_PROBE_CANARY}"
    assert reporter._model_label("a-fallback-model") == "a-fallback-model"
    client = reporter._make_model_client(object())
    assert client._model_id == CANARY
    assert client._model_label == "${ASH_PROBE_CANARY}"


# ---------------------------------------------------------------------------
# A set member a file read from the environment
# ---------------------------------------------------------------------------

# The loader's own pairing walks mappings and lists, so a set member a file read
# from the environment has no reference, no rewrite and no redaction value of its
# own. Every load a run makes (load_config_file_for_run) describes it, so each
# writer that starts from such a configuration holds the reference and never the
# value. These cells guard:
#   - the load cell: the configuration's values hold the value, and the record of
#     its JSON-mode dump, the form every writer starts from, holds the reference
#     as a list of one entry and not the value.
#   - the session cell: a registered profile's copy, written by
#     materialize_session_config, holds the reference and not the value.
#   - the client's copy cell: the profile is the base a client's patch applies
#     to, and the copy written after an op elsewhere holds the reference too.
SET_MEMBER = "operator-set-member-read-from-the-environment"
SET_REFERENCE = "${ASH_TEST_SET_MEMBER}"
SET_PROFILE = (
    "project_name: set-profile\n"
    "global_settings:\n"
    "  mcp:\n"
    "    runtime_overrides:\n"
    "      enabled: true\n"
    "      allowed_paths:\n"
    "        - /project_name\n"
    "      denied_paths: []\n"
    "reporters:\n"
    "  aws-security-hub:\n"
    "    options:\n"
    "      custom_labels: !!set\n"
    "        ? ${ASH_TEST_SET_MEMBER}\n"
)


def _a_profile_with_a_set(tmp_path: Path, probe_env) -> Path:
    probe_env.setenv("ASH_TEST_SET_MEMBER", SET_MEMBER)
    probe_env.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    probe_env.setenv("ASH_MCP_TRANSPORT", "stdio")
    return _operator_config(tmp_path, SET_PROFILE, "set.ash.yaml")


def _security_hub_options(document: dict) -> dict:
    return document["reporters"]["aws-security-hub"]["options"]


def test_a_set_member_a_load_read_is_recorded_as_its_reference(tmp_path, probe_env):
    """The load of a file that writes ``custom_labels`` as a set with one member
    read from a variable: the configuration's values hold the value, so every
    message of a run redacts it, and the record of its JSON-mode dump holds the
    reference. The dump is read first (the control): it holds the value, so only
    a rewrite the load made puts the reference in its place."""
    from automated_security_helper.config.config_validator import record_of_config
    from automated_security_helper.config.config_writer import user_config_data
    from automated_security_helper.config.resolve_config import (
        load_config_file_for_run,
    )

    profile = _a_profile_with_a_set(tmp_path, probe_env)

    _document, config = load_config_file_for_run(profile)

    assert SET_MEMBER in config._environment_values, config._environment_values
    dumped = user_config_data(config)
    assert _security_hub_options(dumped)["custom_labels"] == [SET_MEMBER]
    recorded = record_of_config(config, dumped)
    assert _security_hub_options(recorded)["custom_labels"] == [SET_REFERENCE]
    assert SET_MEMBER not in json.dumps(recorded)


def test_a_registered_profiles_set_member_is_written_to_the_session_copy_by_its_reference(
    tmp_path, probe_env
):
    """The copy the MCP server writes into a session's sandbox for a registered
    profile whose file reads a set member from the environment holds the
    reference, and the text holds the value nowhere."""
    from automated_security_helper.cli.mcp import profile_registry

    profile = _a_profile_with_a_set(tmp_path, probe_env)
    registry = profile_registry.register_profiles([f"sets={profile}"])

    written = Path(
        profile_registry.materialize_session_config(
            "session-set", registry["sets"].config
        )
    )

    text = written.read_text(encoding="utf-8")
    assert SET_MEMBER not in text, text
    assert SET_REFERENCE in text, text


def test_a_patched_copy_of_a_profile_with_a_set_member_holds_its_reference(
    tmp_path, probe_env
):
    """The base a client's patch applies to is loaded as a run loads a file. An
    op elsewhere (the project's name) leaves the set alone, and the client's copy
    written from the patched configuration holds the reference, not the value."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.runtime_patch import apply_runtime_patch

    profile = _a_profile_with_a_set(tmp_path, probe_env)
    base = profile_registry.register_profiles([f"sets={profile}"])["sets"].config

    patched = apply_runtime_patch(
        base,
        [{"op": "replace", "path": "/project_name", "value": "patched"}],
        allowlist=base.global_settings.mcp.runtime_overrides,
    )
    written = Path(
        profile_registry.materialize_session_config(
            "session-set", patched, client_patched=True
        )
    )

    text = written.read_text(encoding="utf-8")
    assert patched.project_name == "patched"
    assert SET_MEMBER not in text, text
    assert SET_REFERENCE in text, text


# ---------------------------------------------------------------------------
# A later document of the chain writes a place a base read from the environment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("prod-7c1e", id="inside"),
        pytest.param("other-7c1e", id="control"),
    ],
)
def test_a_bases_reference_under_a_later_files_literal_is_not_recorded(
    tmp_path, probe_env, held
):
    """A base reads ``project_name`` from a variable and the file extending it
    writes ``acme-prod-7c1e``. The scan runs with the later file's text, so its
    record holds that text and no reference of the base: whatever the variable
    holds (``inside``: its value is part of the later text; ``control``: it is
    not), the record is the same."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_PN", held)
    _operator_config(tmp_path, "project_name: ${ASH_PROBE_PN}\n", "base.yaml")
    path = _operator_config(
        tmp_path, "extends: base.yaml\nproject_name: acme-prod-7c1e\n"
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    # The control: the scan holds the later file's text.
    assert config.project_name == "acme-prod-7c1e"
    assert _recorded(config)["project_name"] == "acme-prod-7c1e"


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("prod", id="inside"),
        pytest.param("team-prod", id="equal"),
        pytest.param("other-4e1a", id="control"),
    ],
)
@pytest.mark.parametrize(
    "section, base_key, later_key, option",
    [
        pytest.param("scanners", "my-scanner", "MyScanner", "ruleset", id="scanner"),
        pytest.param("reporters", "s3", "S3Reporter", "bucket_name", id="reporter"),
    ],
)
def test_a_bases_reference_under_a_respelled_plugin_section_is_not_recorded(
    tmp_path, probe_env, section, base_key, later_key, option, held
):
    """A base reads a plugin section's option from a variable, and the file
    extending it writes ``team-prod`` under another spelling of the same
    undeclared section (``my-scanner`` and ``MyScanner``, ``s3`` and
    ``S3Reporter``), which the merge joins under the later file's spelling. The
    scan runs with the later file's text, so the record and the payload hold it
    as written and no reference of the base, whatever the variable holds
    (``inside``: its value is part of the later text; ``equal``: it is that text;
    ``control``: it is neither)."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    probe_env.setenv("ASH_PROBE_RULE", held)
    _operator_config(
        tmp_path,
        f"{section}:\n  {base_key}:\n    options:\n"
        f"      {option}: ${{ASH_PROBE_RULE}}\n",
        "base.yaml",
    )
    path = _operator_config(
        tmp_path,
        f"extends: base.yaml\n{section}:\n  {later_key}:\n    options:\n"
        f"      {option}: team-prod\n",
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    payload = AshAggregatedResults(ash_config=config).to_simple_dict()["ash_config"]
    for dump in (recorded, payload):
        assert dump[section][later_key]["options"][option] == "team-prod", dump
        assert "${ASH_PROBE_RULE}" not in json.dumps(dump, default=str), dump


#: A file that extends ``base.yaml`` and writes the plugin section the base spells
#: ``my-scanner`` two other ways: ``MyScanner`` with the base's option, and
#: ``my_scanner``, the ``-``/``_`` twin of the base's spelling, with a setting of
#: its own. The merge joins the three into one section under the later file's
#: last spelling, and ``MyScanner`` writes over the base's option.
_TWO_SPELLINGS = pytest.mark.parametrize(
    "later, merged_key",
    [
        pytest.param(
            "extends: base.yaml\nscanners:\n"
            "  MyScanner:\n    options:\n      ruleset: team-prod\n"
            "  my_scanner:\n    enabled: true\n",
            "my_scanner",
            id="twin-last",
        ),
        pytest.param(
            "extends: base.yaml\nscanners:\n"
            "  my_scanner:\n    enabled: true\n"
            "  MyScanner:\n    options:\n      ruleset: team-prod\n",
            "MyScanner",
            id="twin-first",
        ),
    ],
)


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("prod", id="inside"),
        pytest.param("team-prod", id="equal"),
        pytest.param("other-4e1a", id="control"),
    ],
)
@_TWO_SPELLINGS
def test_a_bases_reference_under_a_plugin_section_a_later_file_spells_two_ways_is_not_recorded(
    tmp_path, probe_env, later, merged_key, held
):
    """A base reads ``ruleset`` under ``my-scanner``, and the file extending it
    writes ``team-prod`` there under ``MyScanner`` and a setting of its own under
    ``my_scanner``, in either order. The merge joins the three spellings into one
    section, so the scan runs with the later file's text, and the record and the
    payload hold it as written and no reference of the base, whatever the
    variable holds (``inside``: its value is part of the later text; ``equal``: it
    is that text; ``control``: it is neither)."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    probe_env.setenv("ASH_PROBE_RULE", held)
    _operator_config(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n      ruleset: ${ASH_PROBE_RULE}\n",
        "base.yaml",
    )
    path = _operator_config(tmp_path, later)

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    payload = AshAggregatedResults(ash_config=config).to_simple_dict()["ash_config"]
    for dump in (recorded, payload):
        section = dump["scanners"][merged_key]
        assert section["options"]["ruleset"] == "team-prod", dump
        assert "${ASH_PROBE_RULE}" not in json.dumps(dump, default=str), dump


@_TWO_SPELLINGS
def test_a_bases_reference_a_later_file_leaves_alone_under_a_section_it_spells_two_ways_is_recorded(
    tmp_path, probe_env, later, merged_key
):
    """The control: the base also reads ``limit`` there, which neither of the later
    file's spellings writes, so that place keeps the base's value and the record
    holds the base's reference for it, under the section's merged spelling, in
    either order of the later file's spellings. A rule that marked every place
    under a section a later file spells would write the value there instead."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_RULE", "other-4e1a")
    probe_env.setenv("ASH_PROBE_LIMIT", "limit-5b2c")
    _operator_config(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n"
        "      ruleset: ${ASH_PROBE_RULE}\n      limit: ${ASH_PROBE_LIMIT}\n",
        "base.yaml",
    )
    path = _operator_config(tmp_path, later)

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    options = recorded["scanners"][merged_key]["options"]
    assert options["limit"] == "${ASH_PROBE_LIMIT}", recorded
    assert options["ruleset"] == "team-prod", recorded
    assert "limit-5b2c" not in json.dumps(recorded, default=str)


@_TWO_SPELLINGS
def test_ash_config_get_shows_a_bases_reference_a_later_file_leaves_alone_under_a_section_it_spells_two_ways(
    tmp_path, probe_env, later, merged_key
):
    """``ash config get`` for the chain of the control above, in both orders of the
    later file's two spellings: the base also reads ``limit``, which neither
    spelling writes, so that place keeps the base's value under the section's
    merged spelling, and the printed config holds the base's reference there and
    never the value. Where the later file writes ``my_scanner`` first
    (``twin-first``), the section ends under ``MyScanner``, which no ``-``/``_``
    replacement of the base's ``my-scanner`` spells."""
    probe_env.setenv("ASH_PROBE_RULE", "other-4e1a")
    probe_env.setenv("ASH_PROBE_LIMIT", "limit-5b2c")
    _operator_config(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n"
        "      ruleset: ${ASH_PROBE_RULE}\n      limit: ${ASH_PROBE_LIMIT}\n",
        "base.yaml",
    )
    path = _operator_config(tmp_path, later)

    result = CliRunner().invoke(
        app, ["config", "get", str(path)], env={"COLUMNS": "300"}
    )

    assert result.exit_code == 0, result.output
    assert "limit-5b2c" not in result.output
    assert "other-4e1a" not in result.output
    printed = " ".join(result.output.split())
    assert f"{merged_key}:" in printed, result.output
    assert "limit: ${ASH_PROBE_LIMIT}" in printed, result.output
    assert "ruleset: team-prod" in printed, result.output


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("limit-5b2c", id="equal"),
        pytest.param("other-6a1d", id="control"),
    ],
)
def test_a_bases_reference_a_later_file_writes_under_a_twin_of_its_key_is_not_recorded(
    tmp_path, probe_env, held
):
    """A base reads ``limit`` under a plugin option it spells ``rule-set``, and the
    file extending it writes ``rule-set`` with another setting and its twin
    ``rule_set`` with ``limit``. The merge applies both to the base's
    ``rule-set``, so the twin wrote over the base's ``limit``: the record holds
    the later text there, whatever the variable holds (``equal``: it is that
    text; ``control``: it is not)."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_LIMIT", held)
    _operator_config(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n      rule-set:\n"
        "        limit: ${ASH_PROBE_LIMIT}\n",
        "base.yaml",
    )
    path = _operator_config(
        tmp_path,
        "extends: base.yaml\nscanners:\n  my-scanner:\n    options:\n"
        "      rule-set:\n        other: 1\n"
        "      rule_set:\n        limit: limit-5b2c\n",
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    rule_set = recorded["scanners"]["my-scanner"]["options"]["rule-set"]
    assert rule_set["limit"] == "limit-5b2c", recorded
    assert "${ASH_PROBE_LIMIT}" not in json.dumps(recorded, default=str), recorded


def test_a_bases_reference_beside_a_later_key_the_merge_keeps_apart_is_recorded(
    tmp_path, probe_env
):
    """A base reads ``rule-set_v2`` of a plugin section's options from a variable,
    and the file extending it writes ``rule_set_v2`` there. The merge takes a
    later key to a base's key only when replacing all of the later key's ``-``
    with ``_``, or all of its ``_`` with ``-``, gives the base's, which neither
    does here (``rule_set_v2``, ``rule-set-v2``), so the section holds both keys
    and the base's place keeps its value. The record holds the base's reference
    there, and the later text beside it."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_OPT", "opt-9d4f")
    _operator_config(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n      rule-set_v2: ${ASH_PROBE_OPT}\n",
        "base.yaml",
    )
    path = _operator_config(
        tmp_path,
        "extends: base.yaml\nscanners:\n"
        "  my-scanner:\n    options:\n      rule_set_v2: later-3b1e\n",
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    options = recorded["scanners"]["my-scanner"]["options"]
    assert options["rule-set_v2"] == "${ASH_PROBE_OPT}", (
        "the base's place lost its reference"
    )
    assert options["rule_set_v2"] == "later-3b1e", recorded
    assert "opt-9d4f" not in json.dumps(recorded, default=str)


#: A base that reads ``limit`` from a variable under a plugin option it spells
#: ``rule-set`` and also writes ``rule_set``, the ``-``/``_`` twin, with a setting
#: of its own, in either order. A later file's ``rule_set`` goes to the base's own
#: ``rule_set``, its exact spelling, so ``rule-set.limit`` keeps the base's value.
_BOTH_SPELLINGS = pytest.mark.parametrize(
    "base",
    [
        pytest.param(
            "scanners:\n  my-scanner:\n    options:\n"
            "      rule-set:\n        limit: ${ASH_PROBE_LIMIT}\n"
            "      rule_set:\n        other: 1\n",
            id="reference-first",
        ),
        pytest.param(
            "scanners:\n  my-scanner:\n    options:\n"
            "      rule_set:\n        other: 1\n"
            "      rule-set:\n        limit: ${ASH_PROBE_LIMIT}\n",
            id="twin-first",
        ),
    ],
)
#: The file extending that base: it writes ``limit`` under ``rule_set`` only.
_LATER_TWIN = (
    "extends: base.yaml\nscanners:\n  my-scanner:\n    options:\n"
    "      rule_set:\n        limit: later-3b1e\n"
)
#: The variable's value inside the later text, equal to it, and neither.
_LIMIT_HELD = pytest.mark.parametrize(
    "held",
    [
        pytest.param("3b1e", id="inside"),
        pytest.param("later-3b1e", id="equal"),
        pytest.param("limit-5b2c", id="control"),
    ],
)


@_LIMIT_HELD
@_BOTH_SPELLINGS
def test_a_bases_reference_beside_its_own_keys_twin_a_later_file_writes_is_recorded(
    tmp_path, probe_env, base, held
):
    """A base reads ``rule-set.limit`` from a variable and also writes ``rule_set``,
    the ``-``/``_`` twin of ``rule-set``, in either order, and the file extending it
    writes ``rule_set.limit``. The merge takes the later ``rule_set`` to the base's
    own ``rule_set``, its exact spelling, so ``rule-set.limit`` keeps the base's
    value: the record holds the base's reference there and the later text under
    ``rule_set``, whatever the variable holds (``inside``: its value is part of the
    later text; ``equal``: it is that text; ``control``: it is neither). A rule that
    took the later ``rule_set`` to the base's ``rule-set`` too would mark the
    reference, and the record would hold the value."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_LIMIT", held)
    _operator_config(tmp_path, base, "base.yaml")
    path = _operator_config(tmp_path, _LATER_TWIN)

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    options = _recorded(config)["scanners"]["my-scanner"]["options"]
    assert options["rule-set"]["limit"] == "${ASH_PROBE_LIMIT}", options
    assert options["rule_set"] == {"other": 1, "limit": "later-3b1e"}, options


@_LIMIT_HELD
@_BOTH_SPELLINGS
def test_ash_config_get_shows_a_bases_reference_beside_its_own_keys_twin_a_later_file_writes(
    tmp_path, probe_env, base, held
):
    """``ash config get`` for the chain above prints the base's reference at
    ``rule-set.limit`` and the later file's text at ``rule_set.limit``, in either
    order of the base's two keys, and the same whatever the variable holds: where
    its value is part of the later text (``inside``) or is that text (``equal``),
    the later text is still printed as written, since the reference describes the
    base's ``rule-set`` only. The reference is printed once."""
    probe_env.setenv("ASH_PROBE_LIMIT", held)
    _operator_config(tmp_path, base, "base.yaml")
    path = _operator_config(tmp_path, _LATER_TWIN)

    result = CliRunner().invoke(
        app, ["config", "get", str(path)], env={"COLUMNS": "300"}
    )

    assert result.exit_code == 0, result.output
    printed = " ".join(result.output.split())
    assert "rule-set: limit: ${ASH_PROBE_LIMIT}" in printed, result.output
    assert "limit: later-3b1e" in printed, result.output
    assert printed.count("${ASH_PROBE_LIMIT}") == 1, result.output
    if held == "limit-5b2c":
        assert held not in result.output


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("7d2e", id="inside"),
        pytest.param("base-7d2e", id="equal"),
        pytest.param("other-4e1a", id="control"),
    ],
)
def test_a_bases_reference_under_one_of_its_two_spellings_of_a_section_a_later_file_joins_is_not_recorded(
    tmp_path, probe_env, held
):
    """A base writes one undeclared plugin's section under two spellings:
    ``MyScanner``, whose ``ruleset`` it reads from a variable, and ``my_scanner``,
    whose ``ruleset`` it writes as text. The file extending it writes
    ``my-scanner``, which joins all three: the merge folds the base's
    ``my_scanner`` over its ``MyScanner`` first, in the base's order, so the section
    holds the base's text there. The record holds that text and no reference,
    whatever the variable holds (``inside``: its value is part of the text;
    ``equal``: it is the text; ``control``: it is neither)."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_RULE", held)
    _operator_config(
        tmp_path,
        "scanners:\n"
        "  MyScanner:\n    options:\n      ruleset: ${ASH_PROBE_RULE}\n"
        "  my_scanner:\n    options:\n      ruleset: base-7d2e\n",
        "base.yaml",
    )
    path = _operator_config(
        tmp_path, "extends: base.yaml\nscanners:\n  my-scanner:\n    enabled: true\n"
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    assert recorded["scanners"]["my-scanner"]["options"]["ruleset"] == "base-7d2e", (
        recorded
    )
    assert "${ASH_PROBE_RULE}" not in json.dumps(recorded, default=str), recorded


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("7d2e", id="inside"),
        pytest.param("base-7d2e", id="equal"),
        pytest.param("other-4e1a", id="control"),
    ],
)
def test_a_bases_reference_under_the_later_of_its_two_spellings_of_a_section_a_later_file_joins_is_recorded(
    tmp_path, probe_env, held
):
    """The control for the cell above, with the base's two spellings the other
    way round: ``my_scanner`` writes ``ruleset`` as text, and ``MyScanner``,
    after it, reads it from a variable. The merge folds ``MyScanner`` over
    ``my_scanner``, so the section the later file's ``my-scanner`` joins holds
    the variable's value, and the record holds the base's reference there,
    whatever the variable holds. A rule that took every other spelling of the
    section as merged over the reference, and not only the ones after it, would
    write the value there instead."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_RULE", held)
    _operator_config(
        tmp_path,
        "scanners:\n"
        "  my_scanner:\n    options:\n      ruleset: base-7d2e\n"
        "  MyScanner:\n    options:\n      ruleset: ${ASH_PROBE_RULE}\n",
        "base.yaml",
    )
    path = _operator_config(
        tmp_path, "extends: base.yaml\nscanners:\n  my-scanner:\n    enabled: true\n"
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    assert recorded["scanners"]["my-scanner"]["options"]["ruleset"] == (
        "${ASH_PROBE_RULE}"
    ), recorded


@_BOTH_SPELLINGS
def test_a_bases_reference_beside_its_own_keys_twin_under_a_later_files_own_spelling_is_not_recorded(
    tmp_path, probe_env, base
):
    """The control for the cells above: the file extending the same base writes
    ``rule-set.limit``, the base's own spelling, which the merge takes to the base's
    ``rule-set``. That place holds the later text, which holds the variable's value
    (``3b1e``), and the record holds the text as written and no reference, in
    either order of the base's keys."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_LIMIT", "3b1e")
    _operator_config(tmp_path, base, "base.yaml")
    path = _operator_config(
        tmp_path,
        "extends: base.yaml\nscanners:\n  my-scanner:\n    options:\n"
        "      rule-set:\n        limit: later-3b1e\n",
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    recorded = _recorded(config)
    options = recorded["scanners"]["my-scanner"]["options"]
    assert options["rule-set"]["limit"] == "later-3b1e", recorded
    assert options["rule_set"] == {"other": 1}, recorded
    assert "${ASH_PROBE_LIMIT}" not in json.dumps(recorded, default=str), recorded


@_LIMIT_HELD
@_BOTH_SPELLINGS
def test_a_bases_reference_beside_its_own_keys_twin_two_later_files_write_is_recorded(
    tmp_path, probe_env, base, held
):
    """The chain above with a second base after the first: the file extends the
    base that holds both spellings and then a base that writes
    ``rule_set.limit``, and writes ``rule_set.limit`` itself. Each later
    document's ``rule_set`` goes to the ``rule_set`` of the document it is merged
    onto, so ``rule-set.limit`` keeps the first base's value, and the record holds
    its reference there and the file's own text under ``rule_set``, whatever the
    variable holds. A rule that judged the second base against no document would
    take its ``rule_set`` as merged over ``rule-set``."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_LIMIT", held)
    _operator_config(tmp_path, base, "base.yaml")
    _operator_config(
        tmp_path,
        "scanners:\n  my-scanner:\n    options:\n"
        "      rule_set:\n        limit: middle-3b1e\n",
        "middle.yaml",
    )
    path = _operator_config(
        tmp_path,
        "extends: [base.yaml, middle.yaml]\n"
        "scanners:\n  my-scanner:\n    options:\n"
        "      rule_set:\n        limit: later-3b1e\n",
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    options = _recorded(config)["scanners"]["my-scanner"]["options"]
    assert options["rule-set"]["limit"] == "${ASH_PROBE_LIMIT}", options
    assert options["rule_set"] == {"other": 1, "limit": "later-3b1e"}, options


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("prod-7c1e", id="inside"),
        pytest.param("other-7c1e", id="control"),
    ],
)
def test_a_replacing_override_of_a_value_read_from_the_environment_is_recorded_as_the_override(
    tmp_path, probe_env, held
):
    """A replacing ``--config-overrides`` sets ``project_name`` over a file that
    reads it from a variable. The scan runs with the override's text, so the
    record holds it and no reference of the file, whatever the variable holds."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_PN", held)
    path = _operator_config(tmp_path, "project_name: ${ASH_PROBE_PN}\n")

    config = resolve_config(
        config_path=path,
        source_dir=tmp_path / "tree",
        config_overrides=["project_name=acme-prod-7c1e"],
    )

    # The control: the scan holds the override's text.
    assert config.project_name == "acme-prod-7c1e"
    assert _recorded(config)["project_name"] == "acme-prod-7c1e"


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("acme-prod-7c1e", id="equal"),
        pytest.param("other-7c1e", id="control"),
    ],
)
def test_a_profiles_literal_over_its_bases_reference_is_written_to_a_session_as_the_literal(
    tmp_path, probe_env, held
):
    """A registered profile extends a base that reads ``project_name`` from a
    variable and writes ``acme-prod-7c1e`` itself. The session copy writes that
    text as the profile wrote it, and not as the base's reference, even where the
    variable holds that very text (``equal``)."""
    from automated_security_helper.cli.mcp import profile_registry

    probe_env.setenv("ASH_PROBE_PN", held)
    probe_env.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    probe_env.setenv("ASH_MCP_TRANSPORT", "stdio")
    _operator_config(tmp_path, "project_name: ${ASH_PROBE_PN}\n", "base.yaml")
    profile = _operator_config(
        tmp_path,
        "extends: base.yaml\nproject_name: acme-prod-7c1e\n",
        "profile.ash.yaml",
    )
    registry = profile_registry.register_profiles([f"probe={profile}"])

    written = Path(
        profile_registry.materialize_session_config(
            "session-literal", registry["probe"].config, client_patched=False
        )
    )

    text = written.read_text(encoding="utf-8")
    assert _as_written(text)["project_name"] == "acme-prod-7c1e", text


# ---------------------------------------------------------------------------
# What the load reshaped: a relative path it folded a ".." or "./" out of, and a
# list it made of one string
# ---------------------------------------------------------------------------

RELATIVE_CONFIG = (
    "scanners:\n  bandit:\n    options:\n      config_file: ${ASH_PROBE_RELATIVE}\n"
)

#: A relative path a variable gives, and a piece of it that no record, payload or
#: session copy may hold. The load takes the path from its file's directory and
#: folds a ``..`` or a ``./`` out of it (``parent-dir``, ``dot-dir``), so the text
#: the config holds no longer contains the text the variable gave; ``kept-whole``
#: keeps that text after the directory.
_RELATIVE_PATHS = pytest.mark.parametrize(
    "held, canary",
    [
        pytest.param("../shared-6d0a/x-6d0a.yaml", "shared-6d0a", id="parent-dir"),
        pytest.param("./conf-8e2b/x.yaml", "conf-8e2b", id="dot-dir"),
        pytest.param("conf-1f4c/x.yaml", "conf-1f4c", id="kept-whole"),
    ],
)


def _formats(config) -> List[str]:
    """The names ``output_formats`` holds."""
    return [getattr(entry, "value", entry) for entry in config.output_formats]


def _in_a_session_workspace(tmp_path: Path, probe_env) -> None:
    """The environment a session copy is written under, as the cells above set it."""
    probe_env.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    probe_env.setenv("ASH_MCP_TRANSPORT", "stdio")


def _files_holding(root: Path, text: str) -> List[str]:
    """The files under ``root`` whose bytes hold ``text``."""
    if not root.exists():
        return []
    return [
        str(path)
        for path in root.rglob("*")
        if path.is_file() and text.encode("utf-8") in path.read_bytes()
    ]


@_RELATIVE_PATHS
def test_a_relative_path_the_anchoring_folded_is_recorded_as_its_directory_and_the_reference(
    tmp_path, probe_env, held, canary
):
    """The load takes a relative path from its file's directory and folds a ``..``
    or a ``./`` out of it (``parent-dir``, ``dot-dir``), so the text the config
    holds no longer contains the text the variable gave. The record in the results
    file and the body an off-host reporter sends (to_simple_dict) hold that
    directory and the reference, as they do for a path the anchoring kept whole
    (``kept-whole``), and no text the variable gave."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    probe_env.setenv("ASH_PROBE_RELATIVE", held)
    path = _operator_config(tmp_path, RELATIVE_CONFIG)

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    # The control: the load took the path from the file's directory.
    assert os.path.isabs(str(config.scanners.bandit.options.config_file))
    expected = (
        os.path.join(os.path.realpath(tmp_path / "op"), "") + "${ASH_PROBE_RELATIVE}"
    )
    recorded = _recorded(config)
    assert recorded["scanners"]["bandit"]["options"]["config_file"] == expected
    assert canary not in json.dumps(recorded)
    body = AshAggregatedResults(ash_config=config).to_simple_dict()
    options = body["ash_config"]["scanners"]["bandit"]["options"]
    assert options["config_file"] == expected
    assert canary not in json.dumps(body, default=str)


def test_a_list_the_load_made_of_one_reference_is_recorded_as_the_reference(
    tmp_path, probe_env
):
    """``output_formats: ${VAR}`` holding ``sarif,html`` loads as two entries. The
    record holds the reference alone in their place: read back with nothing
    resolved, it is one entry the field refuses (listed as unreadable, so ``ash
    merge`` and ``ash report`` take the field from their operator), where the two
    names would be the value."""
    from automated_security_helper.config.recorded_config import unreadable_references
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    probe_env.setenv("ASH_PROBE_FMT", "sarif,html")
    path = _operator_config(tmp_path, "output_formats: ${ASH_PROBE_FMT}\n")

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    # The control: the field made two names of the variable's text.
    assert _formats(config) == ["sarif", "html"]
    results = AshAggregatedResults(ash_config=config)
    assert _recorded(config)["output_formats"] == ["${ASH_PROBE_FMT}"]
    assert results.to_simple_dict()["ash_config"]["output_formats"] == [
        "${ASH_PROBE_FMT}"
    ]
    read_back = AshAggregatedResults.model_validate_json(
        results.model_dump_json(by_alias=True)
    )
    assert unreadable_references(read_back.ash_config) == [
        ("output_formats", "${ASH_PROBE_FMT}")
    ]


def test_a_list_an_extending_file_wrote_over_a_bases_reference_is_recorded_as_written(
    tmp_path, probe_env
):
    """A base reads ``output_formats`` from a variable that holds ``sarif``, and
    the file extending it writes the list ``[sarif, html]`` itself. The scan runs
    with that list, so the record holds it as written: the base's reference is not
    put in its place, though its text made the first entry."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_FMT", "sarif")
    _operator_config(tmp_path, "output_formats: ${ASH_PROBE_FMT}\n", "base.yaml")
    path = _operator_config(
        tmp_path, "extends: base.yaml\noutput_formats: [sarif, html]\n"
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    # The control: the scan holds the later file's list.
    assert _formats(config) == ["sarif", "html"]
    assert _recorded(config)["output_formats"] == ["sarif", "html"]


def test_a_list_an_appending_override_extended_is_recorded_as_the_reference_and_the_added_entry(
    tmp_path, probe_env
):
    """An appending ``--config-overrides`` adds ``markdown`` to the list the load
    made of one reference's text. The record holds the reference where that text
    made its entries, and the added entry after it."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_FMT", "sarif,html")
    path = _operator_config(tmp_path, "output_formats: ${ASH_PROBE_FMT}\n")

    config = resolve_config(
        config_path=path,
        source_dir=tmp_path / "tree",
        config_overrides=["output_formats+=[markdown]"],
    )

    # The control: the scan holds the entries the text made and the one added.
    assert _formats(config) == ["sarif", "html", "markdown"]
    assert _recorded(config)["output_formats"] == ["${ASH_PROBE_FMT}", "markdown"]


@pytest.mark.parametrize("client_patched", [False, True], ids=["operator", "client"])
@_RELATIVE_PATHS
def test_a_profile_whose_relative_path_the_anchoring_folded_is_not_written_to_a_session(
    tmp_path, probe_env, held, canary, client_patched
):
    """A registered profile reads a relative path from a variable, and the load
    folds a ``..`` or a ``./`` out of it (``parent-dir``, ``dot-dir``). Written as
    the path it now is, a session copy would hold the value, and written as the
    reference, the reference would resolve against the copy's directory, so the
    profile is refused for both copies, naming the variable and not its value.
    ``kept-whole``, which the anchoring keeps after its directory, is refused the
    same way."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.environment_record import (
        EnvironmentValueInPath,
    )

    probe_env.setenv("ASH_PROBE_RELATIVE", held)
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(tmp_path, RELATIVE_CONFIG, "profile.ash.yaml")
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config
    # The control: the load took the path from the profile's directory.
    assert os.path.isabs(str(config.scanners.bandit.options.config_file))

    with pytest.raises(EnvironmentValueInPath) as raised:
        profile_registry.materialize_session_config(
            "session-folded", config, client_patched=client_patched
        )

    assert raised.value.variable == "ASH_PROBE_RELATIVE"
    assert raised.value.key_path == "scanners.bandit.options.config_file"
    assert canary not in str(raised.value)
    assert _files_holding(tmp_path / "mcp-workspaces", canary) == []


@_RELATIVE_PATHS
def test_select_profile_refuses_a_profile_whose_relative_path_the_anchoring_folded(
    tmp_path, probe_env, held, canary
):
    """The tool a client calls answers the refusal in the shape it answers every
    profile it cannot write to a session: a failed answer under the one error type
    a client branches on, naming no value."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.cli.mcp_tools import mcp_select_profile

    probe_env.setenv("ASH_PROBE_RELATIVE", held)
    _in_a_session_workspace(tmp_path, probe_env)
    probe_env.setenv("ASH_MCP_ALLOWED_ROOTS", str(tmp_path))
    probe_env.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    profile_registry.clear_profile_registry()
    profile_registry.clear_all_session_state()
    try:
        profile = _operator_config(tmp_path, RELATIVE_CONFIG, "profile.ash.yaml")
        profile_registry.set_profile_registry(
            profile_registry.register_profiles([f"probe={profile}"])
        )

        result = mcp_select_profile("probe", session_id="session-folded")

        assert result["success"] is False, result
        assert result["error_type"] == "environment_value_in_longer_string", result
        assert canary not in json.dumps(result)
        assert _files_holding(tmp_path / "mcp-workspaces", canary) == []
    finally:
        profile_registry.clear_profile_registry()
        profile_registry.clear_all_session_state()


@pytest.mark.parametrize("client_patched", [False, True], ids=["operator", "client"])
def test_a_profile_whose_chosen_base_writes_a_relative_path_is_not_written_to_a_session(
    tmp_path, probe_env, client_patched
):
    """A registered profile extends a base that a variable names, and the base
    writes checkov's ``config_file`` itself as a relative path. The load takes that
    path from the base's directory, which holds what the variable gave, so a
    session copy that held it would hold part of the value, and written as the
    text the base wrote it would resolve against the copy's directory. The profile
    is refused for both copies, naming the key path and not the directory."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.environment_record import (
        EnvironmentValueInPath,
    )

    probe_env.setenv("ASH_PROBE_TEAM_BASE", "teams-4c7e/base.yaml")
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(
        tmp_path, "extends: ${ASH_PROBE_TEAM_BASE}\n", "profile.ash.yaml"
    )
    base = tmp_path / "op" / "teams-4c7e" / "base.yaml"
    base.parent.mkdir()
    base.write_text(
        "scanners:\n  checkov:\n    options:\n      config_file: lit-5e2b/checkov.yaml\n",
        encoding="utf-8",
    )
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config
    # The control: the load took the path from the base's directory.
    shown = str(config.scanners.checkov.options.config_file)
    assert os.path.isabs(shown)
    assert "teams-4c7e" in shown

    with pytest.raises(EnvironmentValueInPath) as raised:
        profile_registry.materialize_session_config(
            "session-chosen", config, client_patched=client_patched
        )

    assert raised.value.key_path == "scanners.checkov.options.config_file"
    assert "teams-4c7e" not in str(raised.value)
    assert _files_holding(tmp_path / "mcp-workspaces", "teams-4c7e") == []


def test_the_operators_copy_refuses_a_chosen_bases_relative_path_wherever_it_stands(
    tmp_path, probe_env
):
    """The operator's copy of a profile holds no client value, so it is refused
    wherever it holds the text the anchoring made of a chosen base's relative path,
    also where the record names another place for that path. A copy decided only
    by the place the record names would write the path, and with it part of the
    variable's value, whenever that place were not where the dump holds it. The
    client's copy alone is decided by place, since only it holds a client's
    values."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.environment_record import (
        EnvironmentValueInPath,
    )

    probe_env.setenv("ASH_PROBE_TEAM_BASE", "teams-4c7e/base.yaml")
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(
        tmp_path, "extends: ${ASH_PROBE_TEAM_BASE}\n", "profile.ash.yaml"
    )
    base = tmp_path / "op" / "teams-4c7e" / "base.yaml"
    base.parent.mkdir()
    base.write_text(
        "scanners:\n  checkov:\n    options:\n      config_file: lit-5e2b/checkov.yaml\n",
        encoding="utf-8",
    )
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config
    # The precondition: the record holds one rewrite for the path, which the copy
    # reads its place from.
    literals = [r for r in config._written_references if getattr(r, "literal", False)]
    assert len(literals) == 1, "the precondition: no rewrite records the path"
    moved = config.model_copy()
    moved._written_references = [
        r._replace(path=(*r.path[:-1], "not_its_place"))
        if getattr(r, "literal", False)
        else r
        for r in config._written_references
    ]

    with pytest.raises(EnvironmentValueInPath) as raised:
        profile_registry.materialize_session_config("session-moved", moved)

    assert raised.value.key_path == "scanners.checkov.options.config_file"
    assert _files_holding(tmp_path / "mcp-workspaces", "teams-4c7e") == []


def test_a_chosen_bases_path_whose_list_index_is_unknown_is_refused_at_its_list(
    tmp_path,
):
    """Decided by place, as the client's copy is, a relative path a chosen base
    wrote at a list index its file could not name has no place to look at. It is
    refused at its own path whatever the list holds: here a list that does not hold
    it, beside a ``project_name`` that does. The control: with the walk the
    operator's copy keeps, the text is found where it stands."""
    from automated_security_helper.config.environment_record import (
        ENVIRONMENT_VALUE_SHOWN,
        UNKNOWN_INDEX,
        EnvironmentDirectoryInPath,
        EnvironmentReference,
        refuse_a_literal_path_held,
    )

    held = os.path.join(os.path.realpath(tmp_path), "teams-4c7e", "lit-9e1f", "p.guard")
    literal = EnvironmentReference(
        path=("scanners", "cfn-guard", "options", "rules_paths", UNKNOWN_INDEX),
        written=f"{ENVIRONMENT_VALUE_SHOWN}/lit-9e1f/p.guard",
        resolved=held,
        value="",
        anchored=(held, ENVIRONMENT_VALUE_SHOWN),
        literal=True,
    )
    data = {
        "project_name": held,
        "scanners": {"cfn-guard": {"options": {"rules_paths": ["mine.guard"]}}},
    }

    with pytest.raises(EnvironmentDirectoryInPath) as by_place:
        refuse_a_literal_path_held(data, [literal], anywhere=False)
    assert (
        by_place.value.key_path == "scanners.cfn_guard.options.rules_paths.<any index>"
    )

    with pytest.raises(EnvironmentDirectoryInPath) as anywhere:
        refuse_a_literal_path_held(data, [literal])
    assert anywhere.value.key_path == "project_name"


@pytest.mark.parametrize(
    "client_patched, as_written",
    [
        pytest.param(False, "!ENV ${ASH_PROBE_FMT}", id="operator"),
        pytest.param(True, "${ASH_PROBE_FMT}", id="client"),
    ],
)
def test_a_profile_list_made_of_one_reference_is_written_to_a_session_as_the_reference(
    tmp_path, probe_env, client_patched, as_written
):
    """A registered profile reads ``output_formats`` from a variable that holds
    ``sarif,html``. Each session copy holds the reference where the text made two
    entries: the operator's copy tagged ``!ENV``, which a scan reads from the
    environment when it loads the copy and gets the list from, and the client's
    copy as text, which a scan fills from the operator's copy. Written as the
    names instead, the copy would hold the value."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.resolve_config import _load_single_config_file

    probe_env.setenv("ASH_PROBE_FMT", "sarif,html")
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(
        tmp_path, "output_formats: ${ASH_PROBE_FMT}\n", "profile.ash.yaml"
    )
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config
    # The control: the load made two names of the variable's text.
    assert _formats(config) == ["sarif", "html"]

    written = Path(
        profile_registry.materialize_session_config(
            "session-fmt", config, client_patched=client_patched
        )
    )

    text = written.read_text(encoding="utf-8")
    assert _as_written(text)["output_formats"] == as_written, text
    if not client_patched:
        # A scan reads the reference from the environment as it loads the copy.
        assert _formats(_load_single_config_file(written)) == ["sarif", "html"]


#: A profile that reads ``output_formats`` from a variable and lets a client's
#: patch write the list.
PATCHABLE_FORMATS_PROFILE = (
    "output_formats: ${ASH_PROBE_FMT}\n"
    "global_settings:\n"
    "  mcp:\n"
    "    runtime_overrides:\n"
    "      enabled: true\n"
    "      allowed_paths:\n"
    "        - /output_formats\n"
    "        - /output_formats/**\n"
    "      denied_paths: []\n"
    "      replace_default_denied_paths: true\n"
)


@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["sarif", "html"], id="the-variables-names"),
        pytest.param(["sarif", "csv"], id="other-names-control"),
    ],
)
def test_a_client_list_over_a_list_made_of_one_reference_is_written_to_a_session_as_the_client_wrote_it(
    tmp_path, probe_env, names
):
    """A registered profile reads ``output_formats`` from a variable that holds
    ``sarif,html``, and a client's patch replaces the whole list. The list is the
    client's text from then on, so the client's copy holds it as the client wrote
    it and no reference, whether it holds the names the variable gave
    (``the-variables-names``) or others (``other-names-control``). Written as the
    reference where the list still started with the variable's names, the copy
    told the client which list was the right guess."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.runtime_patch import apply_runtime_patch

    probe_env.setenv("ASH_PROBE_FMT", "sarif,html")
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(tmp_path, PATCHABLE_FORMATS_PROFILE, "profile.ash.yaml")
    base = profile_registry.register_profiles([f"probe={profile}"])["probe"].config
    # The control: the load made two names of the variable's text.
    assert _formats(base) == ["sarif", "html"]

    patched = apply_runtime_patch(
        base,
        [{"op": "replace", "path": "/output_formats", "value": names}],
        allowlist=base.global_settings.mcp.runtime_overrides,
    )
    written = Path(
        profile_registry.materialize_session_config(
            "session-fmt", patched, client_patched=True
        )
    )

    text = written.read_text(encoding="utf-8")
    assert _formats(patched) == names
    # Booleans, so a failure does not print the copy.
    held = _as_written(text)["output_formats"] == names
    assert held, "the client's copy does not hold the list as the client wrote it"
    referenced = "${ASH_PROBE_FMT}" in text
    assert not referenced, "the client's copy holds the profile's reference"


#: A profile that reads bandit's one ``additional_formats`` entry from a variable,
#: has a ``patch`` of its own, and lets a client's patch add entries to that list.
#: bandit's list because no ``ALWAYS_DENIED_PATHS`` entry reaches it, no validator
#: reshapes it and the load does not anchor its entries as paths, so the client's
#: op reaches the session copy. An op under a section the floor denies whole
#: (semgrep's, ``/scanners/semgrep/**``) is refused by the policy first, whatever
#: ``denied_paths`` and ``replace_default_denied_paths`` say.
EXTRA_FORMAT_PATCHED_PROFILE = (
    "project_name: operator\n"
    "scanners:\n"
    "  bandit:\n"
    "    options:\n"
    "      additional_formats:\n"
    "        - ${ASH_PROBE_EXTRA_FORMAT}\n"
    "patch:\n"
    "  - op: replace\n"
    "    path: /project_name\n"
    "    value: team\n"
    "global_settings:\n"
    "  mcp:\n"
    "    runtime_overrides:\n"
    "      enabled: true\n"
    "      allowed_paths:\n"
    "        - /scanners/bandit/options/additional_formats/**\n"
    "      denied_paths: []\n"
    "      replace_default_denied_paths: true\n"
)
EXTRA_FORMAT_VALUE = "ash-canary-5b1d-fmt-0123456789"


def _extra_formats(text: str) -> List[str]:
    """bandit's ``additional_formats`` in ``text``, a session copy, each reference
    as written."""
    return _as_written(text)["scanners"]["bandit"]["options"]["additional_formats"]


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param("/" + EXTRA_FORMAT_VALUE, id="the-value-after-a-path-prefix"),
        pytest.param(EXTRA_FORMAT_VALUE, id="the-value-itself"),
        pytest.param("/ash-canary-0000-fmt-9876543210", id="another-text-control"),
    ],
)
def test_a_client_entry_beside_a_reference_a_profiles_patch_placed_is_written_as_the_client_wrote_it(
    tmp_path, probe_env, entry
):
    """A registered profile reads the one entry of bandit's ``additional_formats``
    from a variable and has a ``patch`` of its own, which places every reference it
    follows at a list position it does not measure. A client's patch adds an entry
    before it. The client's copy holds that entry as the client wrote it, whatever
    it holds: the value after a path prefix, the value itself, or another text (the
    control); and the reference at the entry the patch moved it to. Read by shape
    across the list, the first was refused at the client's index and the second was
    written as the reference, so the copy told a right guess from a wrong one."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.runtime_patch import apply_runtime_patch

    probe_env.setenv("ASH_PROBE_EXTRA_FORMAT", EXTRA_FORMAT_VALUE)
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(
        tmp_path, EXTRA_FORMAT_PATCHED_PROFILE, "profile.ash.yaml"
    )
    base = profile_registry.register_profiles([f"probe={profile}"])["probe"].config
    # The precondition: the profile's patch left the reference's list position unknown.
    placed = [
        reference
        for reference in base._environment_references
        if tuple(reference.path)[:4]
        == ("scanners", "bandit", "options", "additional_formats")
    ]
    unknown = len(placed) == 1 and placed[0].position_unknown
    assert unknown, "the precondition: the reference keeps its list position"

    patched = apply_runtime_patch(
        base,
        [
            {
                "op": "add",
                "path": "/scanners/bandit/options/additional_formats/0",
                "value": entry,
            }
        ],
        allowlist=base.global_settings.mcp.runtime_overrides,
    )
    written = Path(
        profile_registry.materialize_session_config(
            "session-extra-format", patched, client_patched=True
        )
    )

    # A boolean, so a failure does not print the copy.
    formats = _extra_formats(written.read_text(encoding="utf-8"))
    held = formats == [entry, "${ASH_PROBE_EXTRA_FORMAT}"]
    assert held, "the client's copy does not hold the client's entry and the reference"


def test_the_operators_copy_still_reads_a_reference_a_profiles_patch_placed_by_its_shape(
    tmp_path, probe_env
):
    """The control for the cell above: the operator's copy holds no client value, so
    a reference whose list position the profile's patch left unknown is still read
    into every entry of its list with its value's shape. The profile's own entry
    that holds the value after a path prefix is refused at its index. Read only at
    the reference's own entry, the copy would write that entry, and with it the
    value, as text."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.environment_record import (
        EnvironmentValueInPath,
    )

    probe_env.setenv("ASH_PROBE_EXTRA_FORMAT", EXTRA_FORMAT_VALUE)
    _in_a_session_workspace(tmp_path, probe_env)
    own_entry = f"        - /opt/{EXTRA_FORMAT_VALUE}\n"
    profile = _operator_config(
        tmp_path,
        EXTRA_FORMAT_PATCHED_PROFILE.replace(
            "        - ${ASH_PROBE_EXTRA_FORMAT}\n",
            "        - ${ASH_PROBE_EXTRA_FORMAT}\n" + own_entry,
        ),
        "profile.ash.yaml",
    )
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config

    with pytest.raises(EnvironmentValueInPath) as raised:
        profile_registry.materialize_session_config("session-extra-format", config)

    assert raised.value.key_path == "scanners.bandit.options.additional_formats.1"
    assert _files_holding(tmp_path / "mcp-workspaces", EXTRA_FORMAT_VALUE) == []


def test_a_profile_list_of_one_reference_entry_is_written_to_a_session_as_that_entry(
    tmp_path, probe_env
):
    """The control: a profile that writes the list itself, with a reference as its
    one entry, has the copy write the list with that entry as the reference. The
    reference stands where its file wrote it, not at the list. The list is
    written in block form: in a flow sequence the ``{`` of ``${`` opens a mapping
    and the file does not parse."""
    from automated_security_helper.cli.mcp import profile_registry

    probe_env.setenv("ASH_PROBE_FMT", "sarif")
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(
        tmp_path, "output_formats:\n  - ${ASH_PROBE_FMT}\n", "profile.ash.yaml"
    )
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config

    written = Path(profile_registry.materialize_session_config("session-entry", config))

    text = written.read_text(encoding="utf-8")
    assert _as_written(text)["output_formats"] == ["!ENV ${ASH_PROBE_FMT}"], text


def test_a_profiles_list_over_its_bases_reference_is_written_to_a_session_as_the_list(
    tmp_path, probe_env
):
    """The control: a profile extends a base that reads ``output_formats`` from a
    variable that holds ``sarif`` and writes the list ``[sarif, html]`` itself. The
    copy writes the list the profile wrote, and not the base's reference."""
    from automated_security_helper.cli.mcp import profile_registry

    probe_env.setenv("ASH_PROBE_FMT", "sarif")
    _in_a_session_workspace(tmp_path, probe_env)
    _operator_config(tmp_path, "output_formats: ${ASH_PROBE_FMT}\n", "base.yaml")
    profile = _operator_config(
        tmp_path,
        "extends: base.yaml\noutput_formats: [sarif, html]\n",
        "profile.ash.yaml",
    )
    config = profile_registry.register_profiles([f"probe={profile}"])["probe"].config

    written = Path(profile_registry.materialize_session_config("session-list", config))

    text = written.read_text(encoding="utf-8")
    assert _as_written(text)["output_formats"] == ["sarif", "html"], text


# ---------------------------------------------------------------------------
# A checkout's config that the operator's file gave a path it read from a variable
# ---------------------------------------------------------------------------


def _a_checkout_under_the_operators_config(
    tmp_path: Path, probe_env, operators_text: str
) -> Tuple[Path, Path]:
    """The operator's file holds ``operators_text``, and ASH_CONFIG names it.
    ``tree/.ash.yaml`` sets nothing of it, so its config is given the operator's
    values for the options the operator decides. Returns the operator's file and
    the checkout's."""
    operator = _operator_config(tmp_path, operators_text)
    own = tmp_path / "tree" / ".ash.yaml"
    own.write_text("project_name: tree-own-3c8e\n", encoding="utf-8")
    probe_env.setenv("ASH_CONFIG", str(operator))
    return operator, own


def _a_checkout_given_the_operators_path(
    tmp_path: Path, probe_env, held: str
) -> Tuple[Path, Path]:
    """The operator's file reads bandit's ``config_file`` from a variable that
    holds ``held``, and ASH_CONFIG names it. ``tree/.ash.yaml`` sets no path, so
    its config is given the operator's for that option. Returns the operator's
    file and the checkout's."""
    probe_env.setenv("ASH_PROBE_RELATIVE", held)
    return _a_checkout_under_the_operators_config(tmp_path, probe_env, RELATIVE_CONFIG)


def test_ash_config_get_shows_a_relative_path_the_trusted_base_gives_by_its_reference(
    tmp_path, probe_env
):
    """The file in the scanned tree sets no ``config_file``, and the operator's
    file, which ASH_CONFIG names, reads it from a variable. The load gives the
    tree's config the operator's path, so ``ash config get`` prints the operator's
    directory and the reference, as it does for the operator's own file, and none
    of the text the variable held."""
    _, own = _a_checkout_given_the_operators_path(
        tmp_path, probe_env, os.path.join("cfg-7a3d", "bandit.yaml")
    )

    result = CliRunner().invoke(
        app,
        ["config", "get", str(own), "--source-dir", str(tmp_path / "tree")],
        env={"COLUMNS": "300"},
    )

    assert result.exit_code == 0, result.output
    assert "cfg-7a3d" not in result.output
    assert "${ASH_PROBE_RELATIVE}" in result.output


@pytest.mark.parametrize(
    "held",
    [
        pytest.param(os.path.join("cfg-7a3d", "bandit.yaml"), id="kept-whole"),
        pytest.param("./cfg-7a3d/bandit.yaml", id="dot-dir"),
    ],
)
def test_a_relative_path_the_trusted_base_gives_a_checkouts_config_is_recorded_as_written(
    tmp_path, probe_env, held
):
    """The record of the tree's config holds the operator's directory and the
    reference where the operator's file read the path: for a path the anchoring
    kept whole and for one it folded a ``./`` out of."""
    from automated_security_helper.config.resolve_config import resolve_config

    operator, own = _a_checkout_given_the_operators_path(tmp_path, probe_env, held)

    config = resolve_config(config_path=own, source_dir=tmp_path / "tree")

    directory = operator.parent.resolve()
    # The control: the load gave the tree's config the operator's path.
    assert (
        Path(str(config.scanners.bandit.options.config_file))
        == directory / "cfg-7a3d" / "bandit.yaml"
    )
    recorded = _recorded(config)
    assert (
        recorded["scanners"]["bandit"]["options"]["config_file"]
        == f"{directory}{os.sep}${{ASH_PROBE_RELATIVE}}"
    )
    assert "cfg-7a3d" not in json.dumps(recorded)


# ---------------------------------------------------------------------------
# A checkout's config that the operator's file gave a tool version, or a choice
# in a plugin's section, it read from a variable
# ---------------------------------------------------------------------------


def _operators_tool_version(section: str) -> str:
    """The operator's file, which reads ``tool_version`` of ``scanners.<section>``
    from a variable."""
    return (
        f"scanners:\n  {section}:\n    options:\n"
        "      tool_version: ${ASH_PROBE_TOOL_RANGE}\n"
    )


@pytest.mark.parametrize("section", ["bandit", "ferret-scan"])
def test_ash_config_get_shows_a_tool_version_the_trusted_base_gives_by_its_reference(
    tmp_path, probe_env, section
):
    """The file in the scanned tree sets no ``tool_version``, and the operator's
    file, which ASH_CONFIG names, reads it from a variable: for a built-in section
    (``bandit``) and for a plugin's (``ferret-scan``). The load gives the tree's
    config the operator's value, so ``ash config get`` prints the reference, and
    none of the specifier set the variable held."""
    probe_env.setenv("ASH_PROBE_TOOL_RANGE", ">=1.7.8,<1.7.97")
    _, own = _a_checkout_under_the_operators_config(
        tmp_path, probe_env, _operators_tool_version(section)
    )

    result = CliRunner().invoke(
        app,
        ["config", "get", str(own), "--source-dir", str(tmp_path / "tree")],
        env={"COLUMNS": "300"},
    )

    assert result.exit_code == 0, result.output
    assert "1.7.97" not in result.output
    assert "${ASH_PROBE_TOOL_RANGE}" in result.output


def test_a_tool_version_the_trusted_base_gives_a_checkouts_config_is_recorded_as_written(
    tmp_path, probe_env
):
    """The record of the tree's config holds the operator's reference where the
    operator's file read ``tool_version``, and none of the specifier set the
    variable held."""
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_TOOL_RANGE", ">=1.7.8,<1.7.97")
    _, own = _a_checkout_under_the_operators_config(
        tmp_path, probe_env, _operators_tool_version("bandit")
    )

    config = resolve_config(config_path=own, source_dir=tmp_path / "tree")

    # The control: the load gave the tree's config the operator's value.
    assert config.scanners.bandit.options.tool_version == ">=1.7.8,<1.7.97"
    recorded = _recorded(config)
    assert (
        recorded["scanners"]["bandit"]["options"]["tool_version"]
        == "${ASH_PROBE_TOOL_RANGE}"
    )
    assert "1.7.97" not in json.dumps(recorded)


def test_a_tool_version_with_no_default_constraint_is_refused_by_name_for_a_text_it_refuses(
    tmp_path, probe_env
):
    """checkov's ``tool_version`` has no default constraint, so a text the field
    refuses would leave it None, which the results file's record, the payload and
    the session copies would write as null where a specifier set is written as
    the reference. The scan's load refuses the reference at the field, naming the
    field and the variable and never the text, so none of them is written."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.core.exceptions import ASHConfigValidationError

    probe_env.setenv("ASH_PROBE_TOOL_RANGE", "not-a-constraint")
    path = _operator_config(tmp_path, _operators_tool_version("checkov"))

    with pytest.raises(ASHConfigValidationError) as refused:
        resolve_config(config_path=path, source_dir=tmp_path / "tree")

    text = str(refused.value)
    assert "ASH_PROBE_TOOL_RANGE" in text, text
    assert "tool_version" in text, text
    assert "not-a-constraint" not in text, "the refusal names the text"


def test_ash_config_get_shows_a_choice_the_trusted_base_gives_a_plugin_section_by_its_reference(
    tmp_path, probe_env
):
    """The operator's file reads ferret-scan's ``use_default_config`` from a
    variable, and the file in the scanned tree writes nothing for ferret-scan. The
    load makes the tree's config a ferret-scan section that holds the operator's
    value, so ``ash config get`` prints the reference, where the dump of a
    plugin's section has no mark to show it by."""
    probe_env.setenv("ASH_PROBE_FERRET_DEFAULT", "false")
    _, own = _a_checkout_under_the_operators_config(
        tmp_path,
        probe_env,
        "scanners:\n  ferret-scan:\n    options:\n"
        "      use_default_config: ${ASH_PROBE_FERRET_DEFAULT}\n",
    )

    result = CliRunner().invoke(
        app,
        ["config", "get", str(own), "--source-dir", str(tmp_path / "tree")],
        env={"COLUMNS": "300"},
    )

    assert result.exit_code == 0, result.output
    assert "${ASH_PROBE_FERRET_DEFAULT}" in result.output


# ---------------------------------------------------------------------------
# A relative path in a base that a variable chose
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "held",
    [
        pytest.param("./cfg-7a3d/bandit.yaml", id="dot-dir"),
        pytest.param(os.path.join("cfg-7a3d", "bandit.yaml"), id="kept-whole"),
    ],
)
def test_a_relative_path_from_a_variable_in_a_base_a_variable_chose_is_recorded_without_its_directory(
    tmp_path, probe_env, held
):
    """The operator's file extends a base that a variable names. The base reads
    bandit's ``config_file`` from another variable, and writes checkov's
    ``config_file`` itself as a relative path. The directory the load takes either
    path from holds what the first variable gave, so the record and the body an
    off-host reporter sends hold ``<value>`` and the reference for the first path
    and ``<value>`` and the path as the base wrote it for the second, for a path
    the anchoring folded a ``./`` out of (``dot-dir``) and for one it kept whole
    (``kept-whole``), and none of either variable's text or the base's directory."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    probe_env.setenv("ASH_PROBE_RELATIVE", held)
    probe_env.setenv("ASH_PROBE_TEAM_BASE", "teams-4c7e/base.yaml")
    path = _operator_config(tmp_path, "extends: ${ASH_PROBE_TEAM_BASE}\n")
    base = tmp_path / "op" / "teams-4c7e" / "base.yaml"
    base.parent.mkdir()
    base.write_text(
        RELATIVE_CONFIG
        + "  checkov:\n    options:\n      config_file: lit-5e2b/checkov.yaml\n",
        encoding="utf-8",
    )

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    # The control: the load took each path from the base's directory.
    directory = (tmp_path / "op" / "teams-4c7e").resolve()
    assert (
        Path(str(config.scanners.bandit.options.config_file))
        == directory / "cfg-7a3d" / "bandit.yaml"
    )
    assert (
        Path(str(config.scanners.checkov.options.config_file))
        == directory / "lit-5e2b" / "checkov.yaml"
    )
    recorded = _recorded(config)
    assert recorded["scanners"]["bandit"]["options"]["config_file"] == (
        os.path.join("<value>", "") + "${ASH_PROBE_RELATIVE}"
    )
    assert recorded["scanners"]["checkov"]["options"]["config_file"] == (
        os.path.join("<value>", "") + "lit-5e2b/checkov.yaml"
    )
    body = AshAggregatedResults(ash_config=config).to_simple_dict()
    for dumped in (json.dumps(recorded), json.dumps(body, default=str)):
        assert "teams-4c7e" not in dumped
        assert "cfg-7a3d" not in dumped


# ---------------------------------------------------------------------------
# A value the field's own validation respells
# ---------------------------------------------------------------------------

#: The unused-suppressions reporter's ``output_format`` lowercases the text it
#: reads, so a value of ``Markdown`` (``respelled``) is held as ``markdown``,
#: which is neither the variable's text nor holds it. ``markdown``
#: (``as-held-control``) is held as it was written.
FORMAT_CONFIG = (
    "reporters:\n"
    "  unused-suppressions:\n"
    "    options:\n"
    "      output_format: ${ASH_PROBE_FORMAT}\n"
)

_RESPELLED = pytest.mark.parametrize(
    "held",
    [
        pytest.param("Markdown", id="respelled"),
        pytest.param("markdown", id="as-held-control"),
    ],
)


def _unused_options(document: dict) -> dict:
    reporters = document["reporters"]
    section = reporters.get("unused-suppressions") or reporters["unused_suppressions"]
    return section["options"]


@_RESPELLED
def test_a_value_its_field_respells_is_recorded_as_written(tmp_path, probe_env, held):
    """The field lowercases the text the variable gave, so the configuration holds
    ``markdown`` whatever spelling the variable has. The record in the results file
    and the body an off-host reporter sends hold the reference there, as they do
    where the field holds the text as it was (``as-held-control``), so neither
    changes with how the variable spells its value."""
    from automated_security_helper.config.resolve_config import resolve_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults

    probe_env.setenv("ASH_PROBE_FORMAT", held)
    path = _operator_config(tmp_path, FORMAT_CONFIG)

    config = resolve_config(config_path=path, source_dir=tmp_path / "tree")

    # The control: the field holds the lowercase text for both spellings.
    assert config.reporters.unused_suppressions.options.output_format == "markdown"
    assert _unused_options(_recorded(config))["output_format"] == (
        "${ASH_PROBE_FORMAT}"
    )
    body = AshAggregatedResults(ash_config=config).to_simple_dict()["ash_config"]
    assert _unused_options(body)["output_format"] == "${ASH_PROBE_FORMAT}"


@_RESPELLED
def test_ash_config_get_shows_a_respelled_value_by_its_reference(
    tmp_path, probe_env, held
):
    """``ash config get`` prints the reference where the field holds the text the
    variable gave in another spelling, as it does where it holds it as it was
    (``as-held-control``), and it loads back as the same setting."""
    probe_env.setenv("ASH_PROBE_FORMAT", held)
    path = _operator_config(tmp_path, FORMAT_CONFIG)

    result = CliRunner().invoke(
        app, ["config", "get", str(path)], env={"COLUMNS": "300"}
    )

    assert result.exit_code == 0, result.output
    assert "output_format: ${ASH_PROBE_FORMAT}" in " ".join(result.output.split())


@_RESPELLED
def test_a_profile_copy_writes_a_respelled_value_by_its_reference_and_loads_back(
    tmp_path, probe_env, held
):
    """A registered profile reads ``output_format`` from a variable, and the field
    lowercases it. The operator's session copy holds the reference tagged ``!ENV``
    where the configuration holds the lowercase text, as it does where the field
    holds the text as it was (``as-held-control``), and a scan that loads the copy
    reads the variable again and gets the same setting."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.config.resolve_config import _load_single_config_file

    probe_env.setenv("ASH_PROBE_FORMAT", held)
    _in_a_session_workspace(tmp_path, probe_env)
    profile = _operator_config(tmp_path, FORMAT_CONFIG, "profile.ash.yaml")
    registry = profile_registry.register_profiles([f"fmt={profile}"])

    written = Path(
        profile_registry.materialize_session_config(
            "session-format", registry["fmt"].config
        )
    )

    text = written.read_text(encoding="utf-8")
    assert _unused_options(_as_written(text))["output_format"] == (
        "!ENV ${ASH_PROBE_FORMAT}"
    )
    # The scan still uses the value: the copy reads it when it is loaded.
    loaded = _load_single_config_file(written)
    assert loaded.reporters.unused_suppressions.options.output_format == "markdown"


@_RESPELLED
def test_a_patched_profile_copy_writes_a_respelled_value_by_its_reference(
    tmp_path, probe_env, held
):
    """The copy a client patched goes in client-config/, where !ENV is not
    resolved. It holds the reference as text where the field lowercased the text
    the variable gave, as it does where the field holds the text as it was
    (``as-held-control``), and the scan fills the value from the operator's copy."""
    from automated_security_helper.cli.mcp import profile_registry
    from automated_security_helper.cli.mcp_tools import mcp_select_profile
    from automated_security_helper.config.resolve_config import resolve_config

    probe_env.setenv("ASH_PROBE_FORMAT", held)
    _in_a_session_workspace(tmp_path, probe_env)
    probe_env.setenv("ASH_MCP_ALLOWED_ROOTS", str(tmp_path))
    probe_env.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    profile_registry.clear_profile_registry()
    profile_registry.clear_all_session_state()
    try:
        profile = _operator_config(
            tmp_path,
            PATCHABLE_PROFILE
            + "  unused-suppressions:\n"
            + "    options:\n"
            + "      output_format: ${ASH_PROBE_FORMAT}\n",
            "patch.ash.yaml",
        )
        profile_registry.set_profile_registry(
            profile_registry.register_profiles([f"patchable={profile}"])
        )

        result = mcp_select_profile(
            "patchable",
            patch_ops=[{"op": "replace", "path": "/project_name", "value": "patched"}],
            session_id="session-format",
        )

        assert result["success"] is True, result
        client_copy = Path(
            profile_registry.resolve_session_config_path("session-format")
        )
        trusted = Path(
            profile_registry.resolve_session_trusted_config_path("session-format")
        )
        client_text = client_copy.read_text(encoding="utf-8")
        assert _unused_options(_as_written(client_text))["output_format"] == (
            "${ASH_PROBE_FORMAT}"
        )
        config = resolve_config(
            config_path=client_copy,
            source_dir=tmp_path / "tree",
            trusted_config_path=trusted,
            untrusted_config=True,
        )
        # The scan uses the value, and the client's own change.
        assert config.project_name == "patched"
        assert config.reporters.unused_suppressions.options.output_format == "markdown"
    finally:
        profile_registry.clear_profile_registry()
        profile_registry.clear_all_session_state()
