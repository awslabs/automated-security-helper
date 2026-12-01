# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``--cli-json-input`` and ``--generate-cli-skeleton`` (issue #290).

The scan tests drive the real ``ash`` Typer app through ``CliRunner`` with
``run_ash_scan`` patched out, so what is asserted is the value the scan command
would have handed to the scan, after click has parsed, cast and defaulted it.
That is the only place a precedence bug or a skipped type check is visible.

The drift tests build a throwaway Typer app with the same command class, so
they show that a parameter nobody wrote JSON-input code for is still accepted,
validated and listed in the skeleton.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from unittest.mock import patch

import pytest
import typer
import typer.utils
from typer.testing import CliRunner

from automated_security_helper.cli.json_input import CliJsonInputCommand
from automated_security_helper.cli.json_input import ARGV_ONLY_PARAMETERS
from automated_security_helper.cli.main import app
from automated_security_helper.cli.scan import run_ash_scan_cli_command
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from automated_security_helper.core.enums import ExecutionStrategy, RunMode

pytestmark = pytest.mark.unit

RUN_ASH_SCAN = "automated_security_helper.cli.scan.run_ash_scan"


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def _write(tmp_path: Path, payload: object, name: str = "params.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


#: The characters of the Rich panel a usage error is printed in.
_PANEL_BORDER = str.maketrans("", "", "│╭╮╰╯─")


def _flat(output: str) -> str:
    """``output`` with the error panel's border and all whitespace removed.

    The panel wraps its text at the console width, so where a line breaks
    depends on how long the message is, and a message that quotes a tmp path
    can break inside a name the test looks for. The names looked for here have
    no whitespace, so they are found in the flattened text wherever the line
    broke.
    """
    return "".join(output.translate(_PANEL_BORDER).split())


def _listed_keys(output: str) -> list[str]:
    """The parameter names an unknown-key refusal lists, in its order.

    The list is read as a whole: a substring check cannot tell ``scanners`` from
    the end of ``add_scanners``.
    """
    found = re.search(r"parameternames(.*?);eachoption", _flat(output))
    assert found is not None, output
    return found[1].split(",")


def _scan_kwargs(mock_run) -> dict:
    assert mock_run.call_count == 1, "the scan was not invoked"
    return mock_run.call_args.kwargs


#: The spellings that read a --cli-json-input document: the subject, and the form with
#: no subject, which runs a command of its own (cli/scan_group.py) through 3.x.
SCAN_FORMS = [
    pytest.param(["scan", "fs"], id="scan-fs"),
    pytest.param(["scan"], id="scan-without-subject"),
]
#: Each form with the key that names the directory in its documents: ``path``, the
#: PATH argument, on the subject, and the deprecated ``source_dir`` on the other.
DIRECTORY_KEYS = [
    pytest.param(["scan", "fs"], "path", id="scan-fs"),
    pytest.param(["scan"], "source_dir", id="scan-without-subject"),
]
#: Each form with the key that names the scanners to run: ``add_scanners`` on the
#: subject, and the deprecated ``scanners`` on the other.
SELECTION_KEYS = [
    pytest.param(["scan", "fs"], "add_scanners", id="scan-fs"),
    pytest.param(["scan"], "scanners", id="scan-without-subject"),
]
#: Each form with both of those keys, for one document.
SCAN_FORM_KEYS = [
    pytest.param(["scan", "fs"], "path", "add_scanners", id="scan-fs"),
    pytest.param(["scan"], "source_dir", "scanners", id="scan-without-subject"),
]


class TestScanJsonInput:
    @pytest.mark.parametrize(
        ("scan", "directory_key", "selection_key"),
        SCAN_FORM_KEYS,
    )
    def test_json_only_invocation(
        self, runner, tmp_path, scan, directory_key, selection_key
    ):
        src = tmp_path / "src"
        src.mkdir()
        params = _write(
            tmp_path,
            {
                directory_key: src.as_posix(),
                "output_dir": (tmp_path / "out").as_posix(),
                selection_key: ["bandit", "semgrep"],
                "strategy": "sequential",
                "offline": True,
                "mode": "local",
            },
        )
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", f"file://{params}"])
        assert result.exit_code == 0, result.output
        kwargs = _scan_kwargs(mock_run)
        assert kwargs["source_dir"] == src.as_posix()
        assert kwargs["output_dir"] == (tmp_path / "out").as_posix()
        assert list(kwargs[selection_key]) == ["bandit", "semgrep"]
        # Cast through the click type exactly as the flag would be: an enum, not
        # the string that was in the file.
        assert kwargs["strategy"] == ExecutionStrategy.SEQUENTIAL
        assert kwargs["offline"] is True
        assert kwargs["mode"] == RunMode.local

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_plain_path_is_accepted_as_well_as_file_uri(self, runner, tmp_path, scan):
        params = _write(tmp_path, {"offline": True})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(params)])
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["offline"] is True

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_flag_spelling_keys_are_accepted(self, runner, tmp_path, scan):
        params = _write(
            tmp_path,
            {"--strategy": "sequential", "--python-only": True, "--formats": ["sarif"]},
        )
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(params)])
        assert result.exit_code == 0, result.output
        kwargs = _scan_kwargs(mock_run)
        assert kwargs["strategy"] == ExecutionStrategy.SEQUENTIAL
        assert kwargs["python_based_plugins_only"] is True
        assert [f.value for f in kwargs["output_formats"]] == ["sarif"]

    @pytest.mark.parametrize(("scan", "selection_key"), SELECTION_KEYS)
    def test_explicit_flags_override_json(self, runner, tmp_path, scan, selection_key):
        flag = "--" + selection_key.replace("_", "-")
        params = _write(
            tmp_path,
            {
                "strategy": "sequential",
                selection_key: ["bandit", "semgrep"],
                "offline": True,
                "config_overrides": ["global_settings.severity_threshold=LOW"],
            },
        )
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                [
                    *scan,
                    "--cli-json-input",
                    str(params),
                    "--strategy",
                    "parallel",
                    flag,
                    "checkov",
                    "--no-offline",
                ],
            )
        assert result.exit_code == 0, result.output
        kwargs = _scan_kwargs(mock_run)
        assert kwargs["strategy"] == ExecutionStrategy.PARALLEL
        # A list flag on the command line replaces the JSON list; it does not
        # extend it.
        assert list(kwargs[selection_key]) == ["checkov"]
        assert kwargs["offline"] is False
        # Keys the command line did not mention still come from the file.
        assert kwargs["config_overrides"] == ["global_settings.severity_threshold=LOW"]

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_flag_order_relative_to_json_flag_does_not_matter(
        self, runner, tmp_path, scan
    ):
        params = _write(tmp_path, {"strategy": "sequential"})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                [*scan, "--strategy", "parallel", "--cli-json-input", str(params)],
            )
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["strategy"] == ExecutionStrategy.PARALLEL

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_json_overrides_environment_variable(self, runner, tmp_path, scan):
        # ``mode`` has a variable (ASH_MODE) and is no deprecated key. The document's
        # value is neither the default nor the variable's, so a document that was
        # ignored and a variable that won both read differently.
        params = _write(tmp_path, {"mode": "precommit"})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                [*scan, "--cli-json-input", str(params)],
                env={"ASH_MODE": "local"},
            )
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["mode"] == RunMode.precommit

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_a_directory_key_outranks_the_source_dir_variable(
        self, runner, tmp_path, scan
    ):
        src = tmp_path / "from-json"
        src.mkdir()
        params = _write(tmp_path, {"source_dir": src.as_posix()})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                [*scan, "--cli-json-input", str(params)],
                env={"ASH_SOURCE_DIR": (tmp_path / "from-env").as_posix()},
            )
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["source_dir"] == src.as_posix()

    def test_a_path_key_replaces_the_source_dir_variable_and_prints_no_line(
        self, runner, tmp_path
    ):
        # ASH_SOURCE_DIR is ambient, so the PATH a document names replaces it, and
        # nothing in the command spells a deprecated option or variable.
        src = tmp_path / "src"
        other = tmp_path / "other"
        src.mkdir()
        other.mkdir()
        params = _write(tmp_path, {"path": src.as_posix()})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                ["scan", "fs", "--cli-json-input", str(params)],
                env={"ASH_SOURCE_DIR": other.as_posix()},
            )
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["source_dir"] == src.as_posix()
        assert "Deprecated:" not in result.stderr, result.stderr
        assert "deprecat" not in result.output.lower(), result.output

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_environment_variable_still_applies_to_keys_json_omits(
        self, runner, tmp_path, scan
    ):
        env_src = tmp_path / "from-env"
        env_src.mkdir()
        params = _write(tmp_path, {"offline": True})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                [*scan, "--cli-json-input", str(params)],
                env={"ASH_SOURCE_DIR": env_src.as_posix(), "ASH_MODE": "precommit"},
            )
        assert result.exit_code == 0, result.output
        kwargs = _scan_kwargs(mock_run)
        assert kwargs["source_dir"] == env_src.as_posix()
        # The control for the document-over-variable tests: a variable no key
        # names is read.
        assert kwargs["mode"] == RunMode.precommit

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_null_value_means_not_provided(self, runner, tmp_path, scan):
        params = _write(tmp_path, {"strategy": None, "offline": True})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(params)])
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["strategy"] == ExecutionStrategy.PARALLEL

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_stdin_input(self, runner, scan):
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(
                app,
                [*scan, "--cli-json-input", "-"],
                input=json.dumps({"strategy": "sequential", "offline": True}),
            )
        assert result.exit_code == 0, result.output
        kwargs = _scan_kwargs(mock_run)
        assert kwargs["strategy"] == ExecutionStrategy.SEQUENTIAL
        assert kwargs["offline"] is True


class TestScanJsonInputErrors:
    def _invoke(self, runner, tmp_path, payload, scan=("scan", "fs")):
        params = _write(tmp_path, payload)
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(params)])
        return result, mock_run

    # A subject's refusal lists the keys a document can be written with and print no
    # deprecation line: the deprecated keys its documents are still read with are left
    # out. The form with no subject, deprecated as a whole, lists every key.
    @pytest.mark.parametrize(
        ("scan", "listed", "not_listed"),
        [
            pytest.param(
                ["scan", "fs"],
                {"path", "output_dir", "only_scanners", "add_scanners"},
                {"source_dir", "scanners"},
                id="scan-fs",
            ),
            pytest.param(
                ["scan", "workspace"],
                {"file", "output_dir", "only_scanners", "add_scanners"},
                {"scanners"},
                id="scan-workspace",
            ),
            pytest.param(
                ["scan"],
                {"path", "source_dir", "scanners"},
                set(),
                id="scan-without-subject",
            ),
        ],
    )
    def test_unknown_key_names_the_key_and_valid_ones(
        self, runner, tmp_path, scan, listed, not_listed
    ):
        payload = {"sauce_dir": "x"}
        result, mock_run = self._invoke(runner, tmp_path, payload, scan)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "'sauce_dir'" in _flat(result.output)
        offered = set(_listed_keys(result.output))
        assert listed <= offered, offered
        assert not offered & not_listed, offered

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_wrong_enum_value_points_at_the_key(self, runner, tmp_path, scan):
        result, mock_run = self._invoke(
            runner, tmp_path, {"strategy": "sideways"}, scan
        )
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "'strategy'" in _flat(result.output)
        assert "sideways" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_wrong_int_value_points_at_the_key(self, runner, tmp_path, scan):
        result, mock_run = self._invoke(
            runner, tmp_path, {"shard_index": "zero", "shard_count": 2}, scan
        )
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "'shard_index'" in _flat(result.output)

    @pytest.mark.parametrize(("scan", "directory_key"), DIRECTORY_KEYS)
    def test_list_for_scalar_parameter_is_rejected(
        self, runner, tmp_path, scan, directory_key
    ):
        # A string parameter would otherwise accept str(['a', 'b']).
        payload = {directory_key: ["a", "b"]}
        result, mock_run = self._invoke(runner, tmp_path, payload, scan)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert f"'{directory_key}'" in _flat(result.output)

    @pytest.mark.parametrize(("scan", "selection_key"), SELECTION_KEYS)
    def test_scalar_for_list_parameter_is_rejected(
        self, runner, tmp_path, scan, selection_key
    ):
        payload = {selection_key: "bandit"}
        result, mock_run = self._invoke(runner, tmp_path, payload, scan)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert f"'{selection_key}'" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_boolean_for_non_boolean_parameter_is_rejected(
        self, runner, tmp_path, scan
    ):
        # int(True) == 1, so without this check `true` would become shard 1.
        result, mock_run = self._invoke(
            runner, tmp_path, {"shard_index": True, "shard_count": 2}, scan
        )
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "'shard_index'" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_object_for_parameter_is_rejected(self, runner, tmp_path, scan):
        result, mock_run = self._invoke(runner, tmp_path, {"config": {"a": 1}}, scan)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "'config'" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_same_parameter_under_two_spellings_is_rejected(
        self, runner, tmp_path, scan
    ):
        result, mock_run = self._invoke(
            runner,
            tmp_path,
            {"strategy": "parallel", "--strategy": "sequential"},
            scan,
        )
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "strategy" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_top_level_must_be_an_object(self, runner, tmp_path, scan):
        result, mock_run = self._invoke(
            runner, tmp_path, ["strategy", "parallel"], scan
        )
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "object" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_duplicate_key_in_document_is_rejected(self, runner, tmp_path, scan):
        path = tmp_path / "dup.json"
        path.write_text('{"strategy": "parallel", "strategy": "sequential"}')
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(path)])
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "strategy" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_malformed_json_is_rejected(self, runner, tmp_path, scan):
        path = tmp_path / "bad.json"
        path.write_text("{not json")
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(path)])
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "JSON" in _flat(result.output)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_missing_file_is_rejected(self, runner, tmp_path, scan):
        missing = tmp_path / ("a-directory-name-long-enough" * 4) / "absent.json"
        missing.parent.mkdir()
        # The control: longer than a console line, so a refusal that wrapped
        # it would split the path (the one-line contract
        # tests/unit/cli/test_usage_errors_naming_a_path_on_one_line.py pins
        # for the other usage errors).
        assert len(str(missing)) > 120
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(missing)])
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        error_lines = [
            line for line in result.output.splitlines() if line.startswith("Error: ")
        ]
        assert len(error_lines) == 1, result.output
        assert str(missing) in error_lines[0], result.output

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    @pytest.mark.parametrize("shape", ["missing", "a-directory"])
    def test_an_unreadable_document_path_is_named_once(
        self, runner, tmp_path, shape, scan
    ):
        path = tmp_path / "params.json"
        if shape == "a-directory":
            path.mkdir()
        # The control: the OS's own error names the same path, so a refusal that
        # appends its text to "cannot read <path>" names the path twice.
        with pytest.raises(OSError) as raised:
            Path(str(path)).read_text(encoding="utf-8")
        assert os.fsdecode(raised.value.filename) == str(path)
        reason = f"[Errno {raised.value.errno}] {raised.value.strerror}"
        assert raised.value.strerror, reason
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(path)])
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert not mock_run.called
        assert result.output.count(str(path)) == 1, result.output
        assert reason in result.output, result.output

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_a_rewritten_document_path_is_still_named_once(
        self, runner, tmp_path, monkeypatch, scan
    ):
        # Path() rewrites "./params.json" to "params.json" before the open, so
        # the OSError's own filename is not the string the command was given.
        # The one-name drop compares them as paths (utils/error_text.py), so
        # the refusal still names the path once, as typed.
        monkeypatch.chdir(tmp_path)
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", "./params.json"])
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert not mock_run.called
        assert "./params.json" in result.output, result.output
        # One occurrence covers both spellings: the as-typed name contains the
        # rewritten one, so a second, OSError-sourced "params.json" would
        # raise the count to two.
        assert result.output.count("params.json") == 1, result.output

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_meta_options_cannot_be_set_from_json(self, runner, tmp_path, scan):
        result, mock_run = self._invoke(
            runner, tmp_path, {"cli_json_input": "other.json"}, scan
        )
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert not mock_run.called
        assert "'cli_json_input'" in _flat(result.output)

    @pytest.mark.parametrize(("scan", "directory_key"), DIRECTORY_KEYS)
    def test_no_environment_expansion_in_values(
        self, runner, tmp_path, monkeypatch, scan, directory_key
    ):
        monkeypatch.setenv("ASH_TEST_290", "expanded")
        # The scan refuses a source directory that does not exist, so the literal,
        # unexpanded name has to exist (relative to the working directory) for the
        # assertion below to be reached.
        monkeypatch.chdir(tmp_path)
        (tmp_path / "$ASH_TEST_290").mkdir()
        params = _write(tmp_path, {directory_key: "$ASH_TEST_290"})
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(params)])
        assert result.exit_code == 0, result.output
        assert _scan_kwargs(mock_run)["source_dir"] == "$ASH_TEST_290"


class TestSkeleton:
    def test_skeleton_lists_every_scan_parameter_by_name(self, runner):
        result = runner.invoke(app, ["scan", "--generate-cli-skeleton"])
        assert result.exit_code == 0, result.output
        skeleton = json.loads(result.stdout)
        params = typer.utils.get_params_from_function(run_ash_scan_cli_command)
        # Hidden options are not part of the structured input (json_input_parameters):
        # --config-from-scanned-repository, --config-file-from-scanned-repository,
        # --config-file-from-another-checkout, --ash-config-from-host and
        # --require-scanner-selection are what container mode passes the scan it
        # starts, not operator settings.
        hidden = {
            name
            for name, meta in params.items()
            if getattr(meta.default, "hidden", False)
        }
        expected = (
            {
                name
                for name, meta in params.items()
                if meta.annotation is not typer.Context
            }
            - hidden
            # The express flag is read from the raw command line before any
            # document is opened, so a document key for it could never take
            # effect; it is kept out of the skeleton (json_input.py).
            - ARGV_ONLY_PARAMETERS
        ) | {
            # `scan fs` takes the directory as an argument; the engine's own
            # signature has none (it is the source_dir option there).
            "path"
        }
        assert hidden == {
            "config_from_scanned_repository",
            "config_file_from_scanned_repository",
            "config_file_from_another_checkout",
            "ash_config_from_host",
            "require_scanner_selection",
        }
        assert set(skeleton) == expected

    def test_the_workspace_subject_skeleton_lists_the_parameters_it_takes(self, runner):
        result = runner.invoke(app, ["scan", "workspace", "--generate-cli-skeleton"])
        assert result.exit_code == 0, result.output
        skeleton = json.loads(result.stdout)
        params = typer.utils.get_params_from_function(run_ash_scan_cli_command)
        hidden = {
            name
            for name, meta in params.items()
            if getattr(meta.default, "hidden", False)
        }
        # What a workspace scan does not take: the options that read one directory,
        # an image or a remote repository, and the engine's `workspace`, which is
        # the subject's FILE argument there. The changed-files scope is taken: each
        # project is scoped by a diff of its own repository.
        not_taken = {
            "source_dir",
            "use_existing",
            "staged",
            "baseline",
            "shard_index",
            "shard_count",
            "image",
            "image_archive",
            "image_layout",
            "source_git",
            "git_ref",
            "git_depth",
            "workspace",
        }
        expected = (
            {
                name
                for name, meta in params.items()
                if meta.annotation is not typer.Context
            }
            - hidden
            - ARGV_ONLY_PARAMETERS
            - not_taken
            # Taken, and still read from a document, but deprecated: the skeleton
            # leaves it out.
            - {"scanners"}
        ) | {"file"}
        assert set(skeleton) == expected
        assert skeleton["file"] is None
        assert {"workspace_config", "allow_missing_projects", "dry_run"} <= set(
            skeleton
        )
        assert {"changed_files_only", "base_ref"} <= set(skeleton)

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_the_express_key_is_refused_with_the_flag_to_use(
        self, runner, tmp_path, scan
    ):
        """The thin client decides express/cold from the raw argv before any
        JSON document is opened, so an "express" key could only ever be
        silently ignored -- and a silently ignored "express": false is a scan
        the operator asked to run cold. It is refused instead, naming the
        command-line flag."""
        for key, value in (("express", True), ("--express", False)):
            params = _write(tmp_path, {key: value})
            with patch(RUN_ASH_SCAN) as mock_run:
                result = runner.invoke(app, [*scan, "--cli-json-input", str(params)])
            assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
            assert "--express" in _flat(result.output)
            assert "commandline" in _flat(result.output).replace("-", "")
            assert not mock_run.called

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_skeleton_does_not_run_the_scan(self, runner, scan):
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--generate-cli-skeleton"])
        assert result.exit_code == 0, result.output
        assert not mock_run.called

    @pytest.mark.parametrize(("scan", "directory_key"), DIRECTORY_KEYS)
    def test_skeleton_values_are_defaults(self, runner, scan, directory_key):
        skeleton = json.loads(
            runner.invoke(app, [*scan, "--generate-cli-skeleton"]).stdout
        )
        assert skeleton["strategy"] == "parallel"
        assert skeleton[directory_key] is None
        assert skeleton["progress"] is True

    @pytest.mark.parametrize("scan", SCAN_FORMS)
    def test_skeleton_round_trips_into_cli_json_input(self, runner, tmp_path, scan):
        skeleton = runner.invoke(app, [*scan, "--generate-cli-skeleton"]).stdout
        path = tmp_path / "skeleton.json"
        path.write_text(skeleton, encoding="utf-8")

        with patch(RUN_ASH_SCAN) as from_skeleton:
            via_json = runner.invoke(app, [*scan, "--cli-json-input", str(path)])
        with patch(RUN_ASH_SCAN) as from_flags:
            via_flags = runner.invoke(app, scan)

        assert via_json.exit_code == 0, via_json.output
        assert via_flags.exit_code == 0, via_flags.output
        assert _scan_kwargs(from_skeleton) == _scan_kwargs(from_flags)

    @pytest.mark.parametrize(("scan", "selection_key"), SELECTION_KEYS)
    def test_edited_skeleton_round_trips(self, runner, tmp_path, scan, selection_key):
        skeleton = json.loads(
            runner.invoke(app, [*scan, "--generate-cli-skeleton"]).stdout
        )
        skeleton["strategy"] = "sequential"
        skeleton[selection_key] = ["bandit"]
        path = _write(tmp_path, skeleton)
        with patch(RUN_ASH_SCAN) as mock_run:
            result = runner.invoke(app, [*scan, "--cli-json-input", str(path)])
        assert result.exit_code == 0, result.output
        kwargs = _scan_kwargs(mock_run)
        assert kwargs["strategy"] == ExecutionStrategy.SEQUENTIAL
        assert list(kwargs[selection_key]) == ["bandit"]


# Each deprecated spelling (``ash scan`` with no subject, ``ash build-image``, ``ash
# report`` and ``ash merge``) is a command of its own through 3.x, so it takes a
# document and prints a skeleton beside the spelling that replaces it.
@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["scan", "fs"], id="scan-fs"),
        pytest.param(["scan"], id="scan-without-subject"),
        pytest.param(["container", "build"], id="container-build"),
        pytest.param(["build-image"], id="build-image"),
        pytest.param(["results", "report"], id="results-report"),
        pytest.param(["report"], id="report"),
        pytest.param(["results", "merge"], id="results-merge"),
        pytest.param(["merge"], id="merge"),
    ],
)
def test_commands_expose_both_options(runner, command):
    result = runner.invoke(app, [*command, "--help"])
    assert result.exit_code == 0, result.output
    # Rich styles each dash-separated segment of a flag separately.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
    assert "--cli-json-input" in plain
    assert "--generate-cli-skeleton" in plain


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["container", "build"], id="container-build"),
        pytest.param(["build-image"], id="build-image"),
        pytest.param(["results", "report"], id="results-report"),
        pytest.param(["report"], id="report"),
        pytest.param(["results", "merge"], id="results-merge"),
        pytest.param(["merge"], id="merge"),
    ],
)
def test_other_commands_produce_a_skeleton(runner, command):
    result = runner.invoke(app, [*command, "--generate-cli-skeleton"])
    assert result.exit_code == 0, result.output
    assert isinstance(json.loads(result.stdout), dict)


class TestNoDrift:
    """A parameter added to a command needs no JSON-input code of its own."""

    @staticmethod
    def _app(captured: dict) -> typer.Typer:
        demo = typer.Typer()

        @demo.command(cls=CliJsonInputCommand)
        def run(
            target: str = typer.Argument("here"),
            brand_new_flag: int = typer.Option(7, "--brand-new-flag"),
            names: list[str] = typer.Option([], "--name"),
        ):
            captured.update(target=target, brand_new_flag=brand_new_flag, names=names)

        @demo.command()
        def other():  # a second command, so `run` is addressed by name
            pass

        return demo

    def test_new_parameter_appears_in_skeleton(self, runner):
        demo = self._app({})
        result = runner.invoke(demo, ["run", "--generate-cli-skeleton"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout) == {
            "target": "here",
            "brand_new_flag": 7,
            "names": [],
        }

    def test_new_parameter_is_accepted_and_cast(self, runner, tmp_path):
        captured: dict = {}
        params = _write(
            tmp_path, {"target": "there", "brand_new_flag": "9", "--name": ["a", "b"]}
        )
        result = runner.invoke(
            self._app(captured), ["run", "--cli-json-input", str(params)]
        )
        assert result.exit_code == 0, result.output
        assert captured == {"target": "there", "brand_new_flag": 9, "names": ["a", "b"]}

    def test_new_parameter_is_validated_by_its_click_type(self, runner, tmp_path):
        captured: dict = {}
        params = _write(tmp_path, {"brand_new_flag": "nine"})
        result = runner.invoke(
            self._app(captured), ["run", "--cli-json-input", str(params)]
        )
        assert result.exit_code == 2
        assert captured == {}
        assert "'brand_new_flag'" in _flat(result.output)

    def test_positional_argument_on_command_line_overrides_json(self, runner, tmp_path):
        captured: dict = {}
        params = _write(tmp_path, {"target": "there"})
        result = runner.invoke(
            self._app(captured),
            ["run", "--cli-json-input", str(params), "argv-wins"],
        )
        assert result.exit_code == 0, result.output
        assert captured["target"] == "argv-wins"
