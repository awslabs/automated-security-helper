"""Pass-through variables and env-file refusals stay loud (pins).

Every assertion is by variable name; no value is printed.
"""

from __future__ import annotations

import sys

import pytest

from automated_security_helper.express import runtime
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.utils import inner_run_outcome
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_refusal,
)

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(sys.platform == "win32", reason="POSIX environments"),
]


def test_a_runner_marker_with_a_newline_is_refused_under_a_wrapper():
    value = "true" + chr(10) + CANARY

    with pytest.raises(rac.RunnerMarkerRefused) as excinfo:
        rac._runner_marker_args(["sudo"], {"GITHUB_ACTIONS": value})

    assert_refusal(excinfo, rac.RunnerMarkerRefused, "GITHUB_ACTIONS")


def test_a_runner_marker_goes_by_name_without_a_wrapper():
    args = rac._runner_marker_args([], {"GITHUB_ACTIONS": "true" + chr(10) + "x"})

    assert args == ["-e", "GITHUB_ACTIONS"]


def test_an_env_file_value_with_a_line_break_is_refused_before_any_directory(
    tmp_path, monkeypatch
):
    import tempfile

    parent = tmp_path / "tmpdir"
    parent.mkdir()
    monkeypatch.setenv("TMPDIR", str(parent))
    monkeypatch.setattr(tempfile, "tempdir", None)

    with pytest.raises(rac.ContainerInputError) as excinfo:
        rac._write_env_file(
            ["DL_VALUE"],
            {"DL_VALUE": "a" + chr(10) + "b"},
            "/usr/bin/docker",
            tmp_path / "src",
            tmp_path / "out",
        )

    assert "DL_VALUE" in str(excinfo.value)
    assert list(parent.iterdir()) == []


def test_the_daemon_environment_keeps_only_the_named_variables():
    mapping = {"PATH": "/usr/bin", "GIT_INDEX_FILE": "x", "DL_SOME_SETTING": "y"}

    kept = runtime.scrubbed_daemon_environment(mapping)

    assert sorted(kept) == sorted(n for n in mapping if n in runtime.DAEMON_ENV_KEPT)


def test_a_value_that_is_not_a_run_id_is_warned_and_not_used(monkeypatch, capture):
    monkeypatch.setenv(inner_run_outcome.OUTER_RUN_ID_ENV, "not-a-run-id")

    run_id = inner_run_outcome.take_outer_run_id()

    assert run_id is None
    assert_ash_warning_naming(capture, inner_run_outcome.OUTER_RUN_ID_ENV)
