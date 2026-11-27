"""The unified results file of a workspace run, read back by the report step and
the stamping steps.

Pins that an entry out of spec is left out of the completed set without
disturbing its siblings, that an unreadable file reads as no information, and
that a file the aggregator did not write is never rewritten.
"""

import json

import pytest
from pydantic import ValidationError

from automated_security_helper.models.workspace import ProjectRunStatus
from automated_security_helper.workspace.aggregation import stamp_run_record
from automated_security_helper.workspace.reporting import (
    _load_workspace_model,
    _projects_with_a_completed_run,
)
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged

pytestmark = pytest.mark.unit

COMPLETED = ProjectRunStatus.COMPLETED.value


def _write(tmp_path, document):
    return write_text(tmp_path / "ash_aggregated_results.json", json.dumps(document))


def test_the_completed_set_holds_each_completed_project(tmp_path):
    path = _write(
        tmp_path,
        {
            "workspace": {
                "projects": [
                    {"project": "api", "status": COMPLETED},
                    {"project": "web", "status": COMPLETED},
                    {"project": "docs", "status": COMPLETED},
                ]
            }
        },
    )

    assert _projects_with_a_completed_run(path) == {"api", "web", "docs"}


def test_an_entry_that_is_not_an_object_is_left_out_and_its_siblings_stay(tmp_path):
    path = _write(
        tmp_path,
        {
            "workspace": {
                "projects": [
                    {"project": "api", "status": COMPLETED},
                    "not an object",
                    {"project": "docs", "status": COMPLETED},
                ]
            }
        },
    )

    assert _projects_with_a_completed_run(path) == {"api", "docs"}


def test_a_unified_file_the_model_refuses_is_refused_whole_not_partly_loaded(tmp_path):
    path = _write(tmp_path, {"metadata": "not an object"})

    with pytest.raises(ValidationError) as excinfo:
        _load_workspace_model(path)

    assert excinfo.value.errors()[0]["loc"][0] == "metadata"


def test_a_file_that_is_not_json_says_nothing_about_projects(tmp_path):
    path = write_text(tmp_path / "ash_aggregated_results.json", '{"workspace": ')

    assert _projects_with_a_completed_run(path) is None


def test_a_file_that_was_not_written_by_the_aggregator_is_never_stamped(tmp_path):
    path = write_text(tmp_path / "ash_aggregated_results.json", '{"metadata": {}}\n')
    before = path.read_bytes()

    assert stamp_run_record(path, {"type": "x"}) is False

    assert_bytes_unchanged(path, before)
